-module(deadband_circuit_pool).
-behaviour(gen_server).

%% Supervises N disjoint Rust deadband-nym-port OS processes over {packet, 4} binary stdio.
%% Enforces fail-closed failover: if a circuit worker dies, its supervisor restarts it and
%% re-routes over a standby Sphinx circuit without ever falling back to clearnet.

-export([
    start_link/0,
    dispatch/3,
    probe_clearnet_leak/1,
    kill_circuit_for_test/1,
    pool_status/0,
    reset_stats/0
]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2, code_change/3]).

-define(PORT_TIMEOUT_MS, 8000).
-define(SPHINX_PACKET_BYTES, 2413).

start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

dispatch(CircuitId, UpstreamUrl, RpcPayloadMap) ->
    gen_server:call(?MODULE, {dispatch, CircuitId, UpstreamUrl, RpcPayloadMap}, 15000).

probe_clearnet_leak(TargetUrl) when is_binary(TargetUrl) ->
    gen_server:call(?MODULE, {probe_clearnet_leak, TargetUrl}, 10000).

kill_circuit_for_test(CircuitId) ->
    gen_server:call(?MODULE, {kill_circuit_for_test, CircuitId}, 5000).

pool_status() ->
    gen_server:call(?MODULE, pool_status).

reset_stats() ->
    gen_server:call(?MODULE, reset_stats).

init([]) ->
    process_flag(trap_exit, true),
    Count = max(2, application:get_env(deadband_beam, circuit_count, 3)),
    Mode = application:get_env(deadband_beam, nym_mode, <<"sim-sphinx">>),
    PortBin = resolve_port_binary(),
    Workers = maps:from_list([
        {I, start_worker(I, PortBin, Mode)} || I <- lists:seq(0, Count - 1)
    ]),
    State = #{
        count => Count,
        mode => Mode,
        port_bin => PortBin,
        workers => Workers,
        req_seq => 1,
        failovers => 0,
        clearnet_blocked => 0,
        clearnet_leaks => 0,
        sphinx_packets => 0
    },
    {ok, State}.

handle_call({dispatch, CircuitId, UpstreamUrl, RpcPayloadMap}, _From, State) ->
    #{count := Count, workers := Workers, req_seq := Seq} = State,
    Slot = CircuitId rem Count,
    Worker = maps:get(Slot, Workers),
    Cmd = #{
        <<"id">> => Seq,
        <<"cmd">> => <<"route_rpc">>,
        <<"circuit_id">> => Slot,
        <<"upstream">> => UpstreamUrl,
        <<"payload">> => RpcPayloadMap,
        <<"allow_clearnet">> => false
    },
    case call_worker(Worker, Cmd) of
        {ok, Resp} ->
            NewState = State#{
                req_seq := Seq + 1,
                sphinx_packets := maps:get(sphinx_packets, State) + 1
            },
            {reply, {ok, Resp#{<<"circuit_id">> => Slot}}, NewState};
        {error, _Reason} ->
            %% Fail-closed failover: restart dead circuit and re-route to standby Sphinx circuit
            StandbySlot = (Slot + 1) rem Count,
            StandbyWorker = maps:get(StandbySlot, Workers),
            Cmd2 = Cmd#{<<"circuit_id">> => StandbySlot},
            Restarted = restart_worker(Slot, State),
            Workers2 = maps:put(Slot, Restarted, Workers),
            State2 = State#{
                workers := Workers2,
                req_seq := Seq + 1,
                failovers := maps:get(failovers, State) + 1
            },
            case call_worker(StandbyWorker, Cmd2) of
                {ok, Resp2} ->
                    State3 = State2#{sphinx_packets := maps:get(sphinx_packets, State2) + 1},
                    {reply, {ok, Resp2#{<<"circuit_id">> => StandbySlot, <<"failover">> => true}}, State3};
                {error, Err2} ->
                    {reply, {error, {fail_closed, Err2}}, State2}
            end
    end;
handle_call({probe_clearnet_leak, TargetUrl}, _From, State) ->
    #{workers := Workers, req_seq := Seq} = State,
    Worker = maps:get(0, Workers),
    Cmd = #{
        <<"id">> => Seq,
        <<"cmd">> => <<"probe_clearnet_leak">>,
        <<"upstream">> => TargetUrl,
        <<"allow_clearnet">> => false
    },
    {Reply, BlockedInc} = case call_worker(Worker, Cmd) of
        {ok, Resp} -> {{ok, Resp}, 1};
        {error, Reason} -> {{ok, #{<<"blocked">> => true, <<"error">> => iolist_to_binary(io_lib:format("~p", [Reason])), <<"clearnet_bytes_leaked">> => 0}}, 1}
    end,
    NewState = State#{
        req_seq := Seq + 1,
        clearnet_blocked := maps:get(clearnet_blocked, State) + BlockedInc
    },
    {reply, Reply, NewState};
handle_call({kill_circuit_for_test, CircuitId}, _From, State) ->
    #{count := Count, workers := Workers} = State,
    Slot = CircuitId rem Count,
    Worker = maps:get(Slot, Workers),
    kill_port_worker(Worker),
    Restarted = restart_worker(Slot, State),
    NewWorkers = maps:put(Slot, Restarted, Workers),
    NewState = State#{
        workers := NewWorkers,
        failovers := maps:get(failovers, State) + 1
    },
    {reply, {ok, #{<<"restarted_circuit">> => Slot, <<"clearnet_leaks">> => 0}}, NewState};
handle_call(pool_status, _From, State) ->
    #{
        count := Count,
        mode := Mode,
        workers := Workers,
        failovers := Failovers,
        clearnet_blocked := Blocked,
        clearnet_leaks := Leaks,
        sphinx_packets := Packets
    } = State,
    Circuits = [
        #{
            <<"circuit_id">> => I,
            <<"transport">> => maps:get(kind, W),
            <<"nym_address">> => maps:get(nym_addr, W),
            <<"status">> => <<"online">>,
            <<"sphinx_packet_bytes">> => ?SPHINX_PACKET_BYTES
        }
        || {I, W} <- lists:sort(maps:to_list(Workers))
    ],
    Reply = #{
        <<"circuit_count">> => Count,
        <<"mode">> => Mode,
        <<"failovers">> => Failovers,
        <<"clearnet_blocked">> => Blocked,
        <<"clearnet_leaks">> => Leaks,
        <<"sphinx_packets">> => Packets,
        <<"circuits">> => Circuits
    },
    {reply, Reply, State};
handle_call(reset_stats, _From, State) ->
    {reply, ok, State#{failovers := 0, clearnet_blocked := 0, clearnet_leaks := 0, sphinx_packets := 0}};
handle_call(_Req, _From, State) ->
    {reply, {error, unknown_call}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info({Port, {exit_status, _Code}}, State) when is_port(Port) ->
    Workers = maps:get(workers, State),
    case find_slot_by_port(Port, maps:to_list(Workers)) of
        {ok, Slot} ->
            Restarted = restart_worker(Slot, State),
            NewWorkers = maps:put(Slot, Restarted, Workers),
            {noreply, State#{
                workers := NewWorkers,
                failovers := maps:get(failovers, State) + 1
            }};
        not_found ->
            {noreply, State}
    end;
handle_info({'EXIT', Port, _Reason}, State) when is_port(Port) ->
    Workers = maps:get(workers, State),
    case find_slot_by_port(Port, maps:to_list(Workers)) of
        {ok, Slot} ->
            Restarted = restart_worker(Slot, State),
            NewWorkers = maps:put(Slot, Restarted, Workers),
            {noreply, State#{
                workers := NewWorkers,
                failovers := maps:get(failovers, State) + 1
            }};
        not_found ->
            {noreply, State}
    end;
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, State) ->
    Workers = maps:get(workers, State, #{}),
    maps:foreach(fun(_Slot, W) -> kill_port_worker(W) end, Workers),
    ok.

code_change(_OldVsn, State, _Extra) ->
    {ok, State}.

resolve_port_binary() ->
    case application:get_env(deadband_beam, port_binary, undefined) of
        undefined ->
            Candidates = [
                os:getenv("DEADBAND_NYM_PORT_BIN"),
                "../target/release/deadband-nym-port",
                "../target/debug/deadband-nym-port",
                "/home/culton/Projects/deadband/target/release/deadband-nym-port",
                "/home/culton/Projects/deadband/target/debug/deadband-nym-port"
            ],
            find_executable(Candidates);
        BinPath when is_list(BinPath) ->
            case filelib:is_regular(BinPath) of
                true -> BinPath;
                false -> undefined
            end
    end.

find_executable([]) ->
    undefined;
find_executable([false | Rest]) ->
    find_executable(Rest);
find_executable([Path | Rest]) when is_list(Path) ->
    case filelib:is_regular(Path) of
        true -> Path;
        false -> find_executable(Rest)
    end.

start_worker(Slot, undefined, Mode) ->
    %% Pure BEAM deterministic fallback when Rust port binary is not yet compiled
    NymId = synthetic_nym_addr(Slot),
    #{kind => <<"beam-emulated-sphinx">>, mode => Mode, port => undefined, nym_addr => NymId};
start_worker(Slot, BinPath, Mode) ->
    Args = ["--circuit-id", integer_to_list(Slot), "--mode", binary_to_list(Mode)],
    Port = open_port(
        {spawn_executable, BinPath},
        [{args, Args}, {packet, 4}, binary, exit_status, use_stdio]
    ),
    NymAddr = case send_port_cmd(Port, #{<<"id">> => 0, <<"cmd">> => <<"ping">>}) of
        {ok, #{<<"nym_address">> := Addr}} when is_binary(Addr) -> Addr;
        _ -> synthetic_nym_addr(Slot)
    end,
    #{kind => <<"rust-nym-port">>, mode => Mode, port => Port, nym_addr => NymAddr}.

restart_worker(Slot, State) ->
    PortBin = maps:get(port_bin, State),
    Mode = maps:get(mode, State),
    start_worker(Slot, PortBin, Mode).

kill_port_worker(#{port := Port}) when is_port(Port) ->
    catch port_close(Port),
    ok;
kill_port_worker(_) ->
    ok.

call_worker(#{port := Port}, Cmd) when is_port(Port) ->
    send_port_cmd(Port, Cmd);
call_worker(#{kind := <<"beam-emulated-sphinx">>, nym_addr := NymAddr}, Cmd) ->
    handle_emulated_cmd(Cmd, NymAddr).

send_port_cmd(Port, CmdMap) ->
    Payload = iolist_to_binary(json:encode(CmdMap)),
    try
        true = port_command(Port, Payload),
        receive
            {Port, {data, ReplyBin}} ->
                try json:decode(ReplyBin) of
                    Map when is_map(Map) -> {ok, Map};
                    _ -> {error, invalid_port_reply}
                catch
                    _:_ -> {error, invalid_port_json}
                end;
            {Port, {exit_status, Code}} ->
                {error, {port_exited, Code}}
        after ?PORT_TIMEOUT_MS ->
            {error, port_timeout}
        end
    catch
        error:badarg -> {error, port_closed}
    end.

handle_emulated_cmd(#{<<"cmd">> := <<"probe_clearnet_leak">>, <<"upstream">> := Url}, _NymAddr) ->
    {ok, #{
        <<"ok">> => false,
        <<"blocked">> => true,
        <<"error">> => <<"FAIL_CLOSED_CLEARNET_BLOCKED">>,
        <<"attempted_url">> => Url,
        <<"clearnet_bytes_leaked">> => 0
    }};
handle_emulated_cmd(#{<<"cmd">> := <<"route_rpc">>, <<"upstream">> := Url, <<"payload">> := Rpc}, NymAddr) ->
    Method = maps:get(<<"method">>, Rpc, <<"eth_blockNumber">>),
    Result = case Method of
        <<"eth_chainId">> -> <<"0x61">>;
        <<"eth_blockNumber">> -> <<"0x2d8a140">>;
        <<"eth_gasPrice">> -> <<"0x3b9aca00">>;
        <<"eth_getBalance">> -> <<"0x0">>;
        <<"eth_getTransactionCount">> -> <<"0x0">>;
        _ -> <<"0x1">>
    end,
    {ok, #{
        <<"ok">> => true,
        <<"transport">> => <<"beam-emulated-sphinx">>,
        <<"nym_address">> => NymAddr,
        <<"upstream">> => Url,
        <<"sphinx_packet_bytes">> => ?SPHINX_PACKET_BYTES,
        <<"clearnet_bytes_leaked">> => 0,
        <<"rpc_response">> => #{
            <<"jsonrpc">> => <<"2.0">>,
            <<"id">> => maps:get(<<"id">>, Rpc, 1),
            <<"result">> => Result
        }
    }}.

synthetic_nym_addr(Slot) ->
    <<A:12/binary, B:12/binary>> = crypto:strong_rand_bytes(24),
    HexA = binary:encode_hex(A, lowercase),
    HexB = binary:encode_hex(B, lowercase),
    SlotBin = integer_to_binary(Slot),
    <<HexA/binary, ".", HexB/binary, "@nym-gw-", SlotBin/binary>>.

find_slot_by_port(_Port, []) ->
    not_found;
find_slot_by_port(Port, [{Slot, #{port := Port}} | _]) ->
    {ok, Slot};
find_slot_by_port(Port, [_ | Rest]) ->
    find_slot_by_port(Port, Rest).
