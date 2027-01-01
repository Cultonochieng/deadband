-module(deadband_addr_router).
-behaviour(gen_server).

%% Maps each queried EVM address to a disjoint (CircuitId, UpstreamRpcId) slot
%% using a per-session ephemeral HMAC key and ETS collision avoidance.

-export([
    start_link/0,
    route_address/1,
    route_broadcast/1,
    extract_address/1,
    circuit_map/0,
    reset_session/0
]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2, code_change/3]).

-define(TABLE, deadband_addr_routes_ets).

start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

route_address(AddressBin) when is_binary(AddressBin) ->
    gen_server:call(?MODULE, {route_address, normalize_addr(AddressBin)}).

%% Broadcasts always rotate to a circuit strictly disjoint from the sender's read circuit.
route_broadcast(AddressBin) when is_binary(AddressBin) ->
    gen_server:call(?MODULE, {route_broadcast, normalize_addr(AddressBin)}).

circuit_map() ->
    gen_server:call(?MODULE, circuit_map).

reset_session() ->
    gen_server:call(?MODULE, reset_session).

%% Extract first 0x-prefixed 40-hex EVM address from JSON-RPC params without creating atoms.
extract_address(Params) when is_list(Params) ->
    find_addr_in_list(Params);
extract_address(Map) when is_map(Map) ->
    find_addr_in_list(maps:values(Map));
extract_address(_) ->
    <<"anonymous">>.

init([]) ->
    ets:new(?TABLE, [named_table, protected, set, {read_concurrency, true}]),
    CircuitCount = application:get_env(deadband_beam, circuit_count, 3),
    Upstreams = application:get_env(deadband_beam, upstreams, default_upstreams()),
    State = #{
        salt => crypto:strong_rand_bytes(32),
        circuit_count => max(2, CircuitCount),
        upstreams => Upstreams,
        next_group => 1,
        slot_loads => init_loads(max(2, CircuitCount))
    },
    {ok, State}.

handle_call({route_address, Addr}, _From, State) ->
    case ets:lookup(?TABLE, Addr) of
        [{Addr, Slot, UpstreamId, UpstreamUrl, GroupId}] ->
            {reply, #{
                circuit_id => Slot,
                upstream_rpc_id => UpstreamId,
                upstream_url => UpstreamUrl,
                address_group => GroupId
            }, State};
        [] ->
            #{
                salt := Salt,
                circuit_count := N,
                upstreams := Upstreams,
                next_group := GroupId,
                slot_loads := Loads
            } = State,
            Preferred = preferred_slot(Salt, Addr, N),
            Slot = choose_least_loaded_slot(Preferred, Loads, N),
            UpstreamId = Slot rem length(Upstreams),
            UpstreamUrl = lists:nth(UpstreamId + 1, Upstreams),
            ets:insert(?TABLE, {Addr, Slot, UpstreamId, UpstreamUrl, GroupId}),
            NewLoads = maps:update_with(Slot, fun(C) -> C + 1 end, 1, Loads),
            NewState = State#{next_group := GroupId + 1, slot_loads := NewLoads},
            {reply, #{
                circuit_id => Slot,
                upstream_rpc_id => UpstreamId,
                upstream_url => UpstreamUrl,
                address_group => GroupId
            }, NewState}
    end;
handle_call({route_broadcast, Addr}, _From, State) ->
    #{circuit_count := N, upstreams := Upstreams, next_group := NextG} = State,
    {ReadSlot, GroupId} = case ets:lookup(?TABLE, Addr) of
        [{Addr, S, _UId, _Url, G}] -> {S, G};
        [] -> {0, NextG}
    end,
    %% Pick a strictly disjoint broadcast circuit from the read circuit
    BroadcastSlot = (ReadSlot + 1) rem N,
    UpstreamId = BroadcastSlot rem length(Upstreams),
    UpstreamUrl = lists:nth(UpstreamId + 1, Upstreams),
    {reply, #{
        circuit_id => BroadcastSlot,
        upstream_rpc_id => UpstreamId,
        upstream_url => UpstreamUrl,
        address_group => GroupId
    }, State};
handle_call(circuit_map, _From, State) ->
    Rows = [
        #{
            <<"address_hash">> => short_hash(Addr, maps:get(salt, State)),
            <<"circuit_id">> => Slot,
            <<"upstream_rpc_id">> => UId,
            <<"upstream_url">> => Url,
            <<"address_group">> => GroupId
        }
        || {Addr, Slot, UId, Url, GroupId} <- ets:tab2list(?TABLE)
    ],
    {reply, Rows, State};
handle_call(reset_session, _From, State) ->
    ets:delete_all_objects(?TABLE),
    N = maps:get(circuit_count, State),
    NewState = State#{
        salt := crypto:strong_rand_bytes(32),
        next_group := 1,
        slot_loads := init_loads(N)
    },
    {reply, ok, NewState};
handle_call(_Req, _From, State) ->
    {reply, {error, unknown_call}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
    ok.

code_change(_OldVsn, State, _Extra) ->
    {ok, State}.

default_upstreams() ->
    [
        <<"https://bsc-testnet-rpc.publicnode.com">>,
        <<"https://data-seed-prebsc-1-s1.bnbchain.org:8545">>,
        <<"https://data-seed-prebsc-2-s1.bnbchain.org:8545">>
    ].

init_loads(N) ->
    maps:from_list([{I, 0} || I <- lists:seq(0, N - 1)]).

preferred_slot(Salt, Addr, N) ->
    <<Word:32/unsigned-big, _/binary>> = crypto:mac(hmac, sha256, Salt, Addr),
    Word rem N.

choose_least_loaded_slot(Preferred, Loads, N) ->
    MinLoad = lists:min(maps:values(Loads)),
    case maps:get(Preferred, Loads, 0) =:= MinLoad of
        true ->
            Preferred;
        false ->
            Candidates = [
                (Preferred + Offset) rem N
                || Offset <- lists:seq(0, N - 1),
                   maps:get((Preferred + Offset) rem N, Loads, 0) =:= MinLoad
            ],
            hd(Candidates)
    end.

normalize_addr(Bin) ->
    string:lowercase(string:trim(Bin)).

short_hash(Addr, Salt) ->
    <<H:6/binary, _/binary>> = crypto:mac(hmac, sha256, Salt, Addr),
    binary:encode_hex(H, lowercase).

find_addr_in_list([]) ->
    <<"anonymous">>;
find_addr_in_list([H | T]) when is_binary(H) ->
    case is_evm_address(H) of
        true -> normalize_addr(H);
        false -> find_addr_in_list(T)
    end;
find_addr_in_list([H | T]) when is_map(H) ->
    case maps:get(<<"to">>, H, maps:get(<<"from">>, H, undefined)) of
        Val when is_binary(Val) ->
            case is_evm_address(Val) of
                true -> normalize_addr(Val);
                false -> find_addr_in_list(T)
            end;
        _ ->
            find_addr_in_list(T)
    end;
find_addr_in_list([_ | T]) ->
    find_addr_in_list(T).

is_evm_address(<<"0x", Rest:40/binary>>) ->
    is_hex(Rest);
is_evm_address(<<"0X", Rest:40/binary>>) ->
    is_hex(Rest);
is_evm_address(_) ->
    false.

is_hex(<<>>) ->
    true;
is_hex(<<C, Rest/binary>>) when
    (C >= $0 andalso C =< $9) orelse
    (C >= $a andalso C =< $f) orelse
    (C >= $A andalso C =< $F)
->
    is_hex(Rest);
is_hex(_) ->
    false.
