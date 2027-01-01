-module(deadband_rate_limiter).
-behaviour(gen_server).

%% ETS sliding-window per-client rate limiter with periodic table sweep.

-export([start_link/0, allow/1, allow/3, reset/0]).
-export([init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2, code_change/3]).

-define(TABLE, deadband_rate_limit_ets).
-define(DEFAULT_LIMIT, 120).
-define(DEFAULT_WINDOW_MS, 60000).
-define(SWEEP_INTERVAL_MS, 30000).

start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

allow(ClientKey) ->
    allow(ClientKey, ?DEFAULT_LIMIT, ?DEFAULT_WINDOW_MS).

allow(ClientKey, Limit, WindowMs) when is_binary(ClientKey), Limit > 0, WindowMs > 0 ->
    Now = erlang:monotonic_time(millisecond),
    WindowStart = Now - WindowMs,
    case ets:lookup(?TABLE, ClientKey) of
        [{ClientKey, Timestamps}] ->
            Fresh = [T || T <- Timestamps, T >= WindowStart],
            case length(Fresh) >= Limit of
                true ->
                    ets:insert(?TABLE, {ClientKey, Fresh}),
                    {error, rate_limited};
                false ->
                    ets:insert(?TABLE, {ClientKey, [Now | Fresh]}),
                    ok
            end;
        [] ->
            ets:insert(?TABLE, {ClientKey, [Now]}),
            ok
    end.

reset() ->
    gen_server:call(?MODULE, reset).

init([]) ->
    ets:new(?TABLE, [named_table, public, set, {write_concurrency, true}, {read_concurrency, true}]),
    erlang:send_after(?SWEEP_INTERVAL_MS, self(), sweep),
    {ok, #{}}.

handle_call(reset, _From, State) ->
    ets:delete_all_objects(?TABLE),
    {reply, ok, State};
handle_call(_Req, _From, State) ->
    {reply, {error, unknown_call}, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(sweep, State) ->
    Cutoff = erlang:monotonic_time(millisecond) - (?DEFAULT_WINDOW_MS * 2),
    sweep_table(ets:first(?TABLE), Cutoff),
    erlang:send_after(?SWEEP_INTERVAL_MS, self(), sweep),
    {noreply, State};
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
    ok.

code_change(_OldVsn, State, _Extra) ->
    {ok, State}.

sweep_table('$end_of_table', _Cutoff) ->
    ok;
sweep_table(Key, Cutoff) ->
    Next = ets:next(?TABLE, Key),
    case ets:lookup(?TABLE, Key) of
        [{Key, Timestamps}] ->
            Fresh = [T || T <- Timestamps, T >= Cutoff],
            case Fresh of
                [] -> ets:delete(?TABLE, Key);
                _ -> ets:insert(?TABLE, {Key, Fresh})
            end;
        [] ->
            ok
    end,
    sweep_table(Next, Cutoff).
