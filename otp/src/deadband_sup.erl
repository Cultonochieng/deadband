-module(deadband_sup).
-behaviour(supervisor).

-export([start_link/0, init/1]).

start_link() ->
    supervisor:start_link({local, ?MODULE}, ?MODULE, []).

init([]) ->
    SupFlags = #{
        strategy => one_for_one,
        intensity => 12,
        period => 10
    },
    Children = [
        #{
            id => deadband_rate_limiter,
            start => {deadband_rate_limiter, start_link, []},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [deadband_rate_limiter]
        },
        #{
            id => deadband_circuit_pool,
            start => {deadband_circuit_pool, start_link, []},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [deadband_circuit_pool]
        },
        #{
            id => deadband_addr_router,
            start => {deadband_addr_router, start_link, []},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [deadband_addr_router]
        },
        #{
            id => deadband_epoch_sched,
            start => {deadband_epoch_sched, start_link, []},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [deadband_epoch_sched]
        },
        #{
            id => deadband_http_srv,
            start => {deadband_http_srv, start_link, []},
            restart => permanent,
            shutdown => 5000,
            type => worker,
            modules => [deadband_http_srv]
        }
    ],
    {ok, {SupFlags, Children}}.
