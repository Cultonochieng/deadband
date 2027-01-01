-module(deadband_beam_tests).
-include_lib("eunit/include/eunit.hrl").

deadband_suite_test_() ->
    {setup,
        fun setup/0,
        fun teardown/1,
        [
            {"disjoint circuits isolate distinct wallet addresses", fun test_disjoint_address_isolation/0},
            {"broadcast rotates away from read circuit", fun test_broadcast_circuit_rotation/0},
            {"clearnet leak probe fails closed with zero bytes leaked", fun test_fail_closed_clearnet_probe/0},
            {"let-it-crash port supervision recovers without clearnet leaks", fun test_supervisor_failover_recovery/0},
            {"atom table stays bounded under arbitrary untrusted JSON keys", fun test_atom_table_exhaustion_defense/0},
            {"poisson schedule collapses linkability vs naive wallet burst", fun test_poisson_comparison_linkability/0},
            {"rate limiter blocks excessive traffic and resets cleanly", fun test_rate_limiter_bounds/0},
            {"http status endpoint returns security headers and pool telemetry", fun test_http_status_and_security_headers/0},
            {"http rpc proxy routes query through disjoint sphinx circuit", fun test_http_rpc_proxy/0},
            {"http rejects oversized body above 65536 bytes", fun test_http_oversized_body_rejected/0},
            {"relay claim accepts valid zero-bnb intent and rejects expired deadline", fun test_relay_claim_validation/0},
            {"audit report exposes zero clearnet leaks and circuit map", fun test_audit_report_schema/0},
            {"http returns 400 on malformed json and 404 on unknown paths", fun test_http_error_handling/0},
            {"rfc-6455 websocket upgrade completes with valid accept key", fun test_ws_upgrade_handshake/0},
            {"circuit pool binds native rust nym port binary when compiled", fun test_native_rust_port_attached/0}
        ]
    }.

setup() ->
    application:set_env(deadband_beam, http_port, 0),
    application:set_env(deadband_beam, circuit_count, 3),
    application:set_env(deadband_beam, poisson_mean_ms, 12),
    application:set_env(deadband_beam, cover_interval_ms, 60000),
    {ok, Started} = application:ensure_all_started(deadband_beam),
    Started.

teardown(Started) ->
    lists:foreach(fun(App) -> application:stop(App) end, lists:reverse(Started)).

test_disjoint_address_isolation() ->
    ok = deadband_addr_router:reset_session(),
    R1 = deadband_addr_router:route_address(<<"0x1111111111111111111111111111111111111111">>),
    R2 = deadband_addr_router:route_address(<<"0x2222222222222222222222222222222222222222">>),
    R3 = deadband_addr_router:route_address(<<"0x3333333333333333333333333333333333333333">>),
    Slots = lists:usort([maps:get(circuit_id, R1), maps:get(circuit_id, R2), maps:get(circuit_id, R3)]),
    ?assertEqual(3, length(Slots)),
    %% Repeated queries for same address stay pinned to its assigned circuit
    R1Again = deadband_addr_router:route_address(<<"0x1111111111111111111111111111111111111111">>),
    ?assertEqual(maps:get(circuit_id, R1), maps:get(circuit_id, R1Again)).

test_broadcast_circuit_rotation() ->
    ok = deadband_addr_router:reset_session(),
    Addr = <<"0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">>,
    ReadRoute = deadband_addr_router:route_address(Addr),
    TxRoute = deadband_addr_router:route_broadcast(Addr),
    ?assertNotEqual(maps:get(circuit_id, ReadRoute), maps:get(circuit_id, TxRoute)).

test_fail_closed_clearnet_probe() ->
    {ok, Res} = deadband_circuit_pool:probe_clearnet_leak(<<"https://bsc-testnet-rpc.publicnode.com">>),
    ?assertEqual(true, maps:get(<<"blocked">>, Res)),
    ?assertEqual(0, maps:get(<<"clearnet_bytes_leaked">>, Res)).

test_supervisor_failover_recovery() ->
    Before = deadband_circuit_pool:pool_status(),
    F0 = maps:get(<<"failovers">>, Before),
    {ok, Killed} = deadband_circuit_pool:kill_circuit_for_test(0),
    ?assertEqual(0, maps:get(<<"clearnet_leaks">>, Killed)),
    After = deadband_circuit_pool:pool_status(),
    ?assert(maps:get(<<"failovers">>, After) > F0),
    ?assertEqual(0, maps:get(<<"clearnet_leaks">>, After)),
    ?assertEqual(3, length(maps:get(<<"circuits">>, After))).

test_atom_table_exhaustion_defense() ->
    Port = deadband_http_srv:port(),
    %% Warm up stdlib modules (json, string, timer) before sampling atom count
    Warm = iolist_to_binary(json:encode(#{<<"method">> => <<"eth_chainId">>, <<"params">> => []})),
    {200, _, _} = http_post(Port, "/rpc", Warm),
    BeforeAtoms = erlang:system_info(atom_count),
    lists:foreach(
        fun(I) ->
            Key = iolist_to_binary(io_lib:format("untrusted_dynamic_key_~B_~B", [I, erlang:unique_integer([positive])])),
            Body = iolist_to_binary(json:encode(#{Key => <<"val">>, <<"method">> => <<"eth_chainId">>, <<"params">> => []})),
            {200, _Hdrs, _Resp} = http_post(Port, "/rpc", Body)
        end,
        lists:seq(1, 50)
    ),
    AfterAtoms = erlang:system_info(atom_count),
    ?assertEqual(BeforeAtoms, AfterAtoms).

test_poisson_comparison_linkability() ->
    {ok, Comp} = deadband_epoch_sched:simulate_comparison(),
    NaiveL = maps:get(<<"linkability_score">>, maps:get(<<"metrics">>, maps:get(<<"naive_wallet">>, Comp))),
    DeadbandL = maps:get(<<"linkability_score">>, maps:get(<<"metrics">>, maps:get(<<"deadband_engine">>, Comp))),
    ?assert(NaiveL >= 0.90),
    ?assert(DeadbandL =< 0.06),
    ?assert(maps:get(<<"linkability_reduction_pct">>, Comp) >= 90.0).

test_rate_limiter_bounds() ->
    ok = deadband_rate_limiter:reset(),
    Key = <<"192.0.2.55">>,
    ?assertEqual(ok, deadband_rate_limiter:allow(Key, 3, 60000)),
    ?assertEqual(ok, deadband_rate_limiter:allow(Key, 3, 60000)),
    ?assertEqual(ok, deadband_rate_limiter:allow(Key, 3, 60000)),
    ?assertEqual({error, rate_limited}, deadband_rate_limiter:allow(Key, 3, 60000)),
    ok = deadband_rate_limiter:reset().

test_http_status_and_security_headers() ->
    Port = deadband_http_srv:port(),
    {Code, Hdrs, Body} = http_get(Port, "/api/status"),
    ?assertEqual(200, Code),
    ?assertEqual(<<"nosniff">>, maps:get(<<"x-content-type-options">>, Hdrs)),
    ?assertEqual(<<"DENY">>, maps:get(<<"x-frame-options">>, Hdrs)),
    ?assert(maps:is_key(<<"content-security-policy">>, Hdrs)),
    ?assert(maps:is_key(<<"strict-transport-security">>, Hdrs)),
    Decoded = json:decode(Body),
    ?assertEqual(<<"deadband_beam">>, maps:get(<<"service">>, Decoded)).

test_http_rpc_proxy() ->
    Port = deadband_http_srv:port(),
    Payload = iolist_to_binary(json:encode(#{
        <<"jsonrpc">> => <<"2.0">>,
        <<"id">> => 7,
        <<"method">> => <<"eth_getBalance">>,
        <<"params">> => [<<"0x4444444444444444444444444444444444444444">>, <<"latest">>]
    })),
    {Code, _Hdrs, Body} = http_post(Port, "/rpc", Payload),
    ?assertEqual(200, Code),
    Decoded = json:decode(Body),
    ?assertEqual(true, maps:get(<<"ok">>, Decoded)),
    ?assertEqual(0, maps:get(<<"clearnet_bytes_leaked">>, Decoded)).

test_http_oversized_body_rejected() ->
    Port = deadband_http_srv:port(),
    Huge = binary:copy(<<"A">>, 70000),
    {Code, _Hdrs, _Body} = http_post(Port, "/rpc", Huge),
    ?assertEqual(413, Code).

test_relay_claim_validation() ->
    Port = deadband_http_srv:port(),
    Now = erlang:system_time(second),
    ValidBody = iolist_to_binary(json:encode(#{
        <<"stealth_owner">> => <<"0x5555555555555555555555555555555555555555">>,
        <<"destination">> => <<"0x6666666666666666666666666666666666666666">>,
        <<"signature_hex">> => <<"0xdeadbeef">>,
        <<"nonce">> => 0,
        <<"deadline">> => Now + 600,
        <<"ciphertext_tag_hex">> => <<"0x1234">>
    })),
    {Code1, _, Body1} = http_post(Port, "/api/relay-claim", ValidBody),
    ?assertEqual(200, Code1),
    ?assertEqual(true, maps:get(<<"accepted">>, json:decode(Body1))),
    ?assertEqual(<<"0.00">>, maps:get(<<"recipient_bnb_required">>, json:decode(Body1))),

    ExpiredBody = iolist_to_binary(json:encode(#{
        <<"stealth_owner">> => <<"0x5555555555555555555555555555555555555555">>,
        <<"destination">> => <<"0x6666666666666666666666666666666666666666">>,
        <<"signature_hex">> => <<"0xdeadbeef">>,
        <<"nonce">> => 1,
        <<"deadline">> => Now - 10
    })),
    {Code2, _, _} = http_post(Port, "/api/relay-claim", ExpiredBody),
    ?assertEqual(400, Code2).

test_audit_report_schema() ->
    Port = deadband_http_srv:port(),
    {Code, _, Body} = http_get(Port, "/api/audit-report"),
    ?assertEqual(200, Code),
    Decoded = json:decode(Body),
    Pool = maps:get(<<"pool">>, Decoded),
    ?assertEqual(0, maps:get(<<"clearnet_leaks">>, Pool)).

test_http_error_handling() ->
    Port = deadband_http_srv:port(),
    {Code1, _, _} = http_post(Port, "/rpc", <<"{not_valid_json">>),
    ?assertEqual(400, Code1),
    {Code2, _, _} = http_get(Port, "/api/does-not-exist"),
    ?assertEqual(404, Code2).

test_ws_upgrade_handshake() ->
    Port = deadband_http_srv:port(),
    {ok, Sock} = gen_tcp:connect({127, 0, 0, 1}, Port, [binary, {packet, raw}, {active, false}], 5000),
    Key = <<"dGhlIHNhbXBsZSBub25jZQ==">>,
    Req = iolist_to_binary([
        "GET /ws HTTP/1.1\r\n",
        "Host: 127.0.0.1\r\n",
        "Upgrade: websocket\r\n",
        "Connection: Upgrade\r\n",
        "Sec-WebSocket-Key: ", Key, "\r\n",
        "Sec-WebSocket-Version: 13\r\n\r\n"
    ]),
    ok = gen_tcp:send(Sock, Req),
    {ok, Resp} = gen_tcp:recv(Sock, 0, 5000),
    gen_tcp:close(Sock),
    ?assertNotEqual(nomatch, binary:match(Resp, <<"101 Switching Protocols">>)),
    ?assertNotEqual(nomatch, binary:match(Resp, <<"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=">>)).

test_native_rust_port_attached() ->
    Status = deadband_circuit_pool:pool_status(),
    Circuits = maps:get(<<"circuits">>, Status),
    ?assertEqual(3, length(Circuits)),
    HasNativeBin =
        filelib:is_regular("../target/release/deadband-nym-port") orelse
        filelib:is_regular("../target/debug/deadband-nym-port"),
    case HasNativeBin of
        true ->
            lists:foreach(
                fun(C) -> ?assertEqual(<<"rust-nym-port">>, maps:get(<<"transport">>, C)) end,
                Circuits
            );
        false ->
            ok
    end.

http_get(Port, Path) ->
    Req = iolist_to_binary(["GET ", Path, " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"]),
    raw_http(Port, Req).

http_post(Port, Path, Body) ->
    Req = iolist_to_binary([
        "POST ", Path, " HTTP/1.1\r\n",
        "Host: 127.0.0.1\r\n",
        "Content-Type: application/json\r\n",
        "Content-Length: ", integer_to_list(byte_size(Body)), "\r\n",
        "Connection: close\r\n\r\n",
        Body
    ]),
    raw_http(Port, Req).

raw_http(Port, ReqBin) ->
    {ok, Sock} = gen_tcp:connect({127, 0, 0, 1}, Port, [binary, {packet, raw}, {active, false}], 5000),
    ok = gen_tcp:send(Sock, ReqBin),
    Resp = recv_all(Sock, <<>>),
    gen_tcp:close(Sock),
    [Head, Body] = binary:split(Resp, <<"\r\n\r\n">>),
    [StatusLine | HdrLines] = binary:split(Head, <<"\r\n">>, [global]),
    [_Proto, CodeBin | _] = binary:split(StatusLine, <<" ">>, [global]),
    Hdrs = lists:foldl(
        fun(L, Acc) ->
            case binary:split(L, <<":">>) of
                [K, V] -> maps:put(string:lowercase(string:trim(K)), string:trim(V), Acc);
                _ -> Acc
            end
        end,
        #{},
        HdrLines
    ),
    {binary_to_integer(CodeBin), Hdrs, Body}.

recv_all(Sock, Acc) ->
    case gen_tcp:recv(Sock, 0, 5000) of
        {ok, Chunk} -> recv_all(Sock, <<Acc/binary, Chunk/binary>>);
        {error, closed} -> Acc
    end.
