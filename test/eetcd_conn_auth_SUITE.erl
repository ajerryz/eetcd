-module(eetcd_conn_auth_SUITE).

-include_lib("eunit/include/eunit.hrl").
-include("eetcd.hrl").

-export([all/0, suite/0, groups/0, init_per_suite/1, end_per_suite/1]).
-export([init_per_group/2, end_per_group/2]).
-export([authenticated_connection/1, refresh_status_token/1, reconnect/1,
         endpoint_status/1, reject_bad_credentials/1]).

%% This suite provisions users and enables auth. Use a fresh, dedicated server.
%% EETCD_AUTH_ENDPOINT=127.0.0.1:2379 rebar3 ct --suite eetcd_conn_auth_SUITE
suite() ->
    [{timetrap, {seconds, 30}}].

all() ->
    [{group, root_all}, {group, root_random},
     {group, user_all}, {group, user_random},
     endpoint_status, reject_bad_credentials].

groups() ->
    [{Group, [], [authenticated_connection, refresh_status_token, reconnect]}
     || Group <- [root_all, root_random, user_all, user_random]].

init_per_suite(Config) ->
    case os:getenv("EETCD_AUTH_ENDPOINT") of
        false ->
            {skip, "Requires a fresh dedicated etcd at EETCD_AUTH_ENDPOINT"};
        Endpoint ->
            {ok, _} = application:ensure_all_started(eetcd),
            {ok, #{version := Version}} = eetcd_maintenance:status(Endpoint, []),
            Name = make_ref(),
            {ok, _} = eetcd:open(Name, [Endpoint]),
            try
                %% Also exercises initialization and health checks without auth.
                check_connection(Name),
                {ok, _} = eetcd_auth:user_add(Name, "root", "root-password"),
                {ok, _} = eetcd_auth:user_grant_role(Name, "root", "root"),
                {ok, _} = eetcd_auth:role_add(Name, "app"),
                {ok, _} = eetcd_auth:role_grant_permission(
                    Name, "app", <<"auth-test/">>, <<"auth-test0">>, 'READWRITE'),
                {ok, _} = eetcd_auth:user_add(Name, "app", "app-password"),
                {ok, _} = eetcd_auth:user_grant_role(Name, "app", "app"),
                {ok, _} = eetcd_auth:auth_enable(Name)
            after
                eetcd:close(Name)
            end,
            [{endpoint, Endpoint}, {version, Version} | Config]
    end.

end_per_suite(Config) ->
    Endpoint = proplists:get_value(endpoint, Config),
    Name = make_ref(),
    {ok, _} = eetcd:open(Name, [Endpoint], credentials("root")),
    try
        {ok, _} = eetcd_auth:auth_disable(Name)
    after
        eetcd:close(Name),
        application:stop(eetcd)
    end,
    ok.

init_per_group(Group, Config) ->
    {User, Mode} = case Group of
        root_all -> {"root", connect_all};
        root_random -> {"root", random};
        user_all -> {"app", connect_all};
        user_random -> {"app", random}
    end,
    [{user, User}, {mode, Mode} | Config].

end_per_group(_Group, _Config) ->
    ok.

authenticated_connection(Config) ->
    with_connection(Config, fun(Name, _Pid) ->
        check_connection(Name),
        case {proplists:get_value(version, Config), proplists:get_value(user, Config)} of
            {<<"3.6.0">>, "app"} ->
                ?assertMatch({error, {grpc_error, #{'grpc-status' := 7}}},
                    eetcd_maintenance_gen:status(eetcd:new(Name)));
            _ -> ok
        end
    end).

refresh_status_token(Config) ->
    with_connection(Config, fun(Name, Pid) ->
        {ok, Gun, _} = eetcd_conn:round_robin_select(Name),
        %% An invalid cached token exercises the same response as an expired one,
        %% without relying on the server's token TTL or timing a sleep.
        sys:replace_state(Pid, fun({State, Data = #{active_conns := Actives}}) ->
            NewActives = [{Host, G, <<"expired-token">>} || {Host, G, _} <- Actives],
            [ets:update_element(?ETCD_CONNS, {Host, Name},
                                {#eetcd_conn.token, <<"expired-token">>})
             || {Host, _, _} <- Actives],
            {State, Data#{active_conns => NewActives}}
        end),
        check_health(Name),
        case proplists:get_value(version, Config) of
            <<"3.5.", _/binary>> ->
                %% 3.5 Status does not validate the token; KV refreshes it instead.
                ok;
            _ ->
                {ok, Gun, CheckedHeaders} = eetcd_conn:round_robin_select(Name),
                ?assertNotEqual(<<"expired-token">>,
                    proplists:get_value(<<"authorization">>, CheckedHeaders))
        end,
        check_connection(Name),
        {ok, Gun, Headers} = eetcd_conn:round_robin_select(Name),
        NewToken = proplists:get_value(<<"authorization">>, Headers),
        ?assert(is_binary(NewToken)),
        ?assertNotEqual(<<"expired-token">>, NewToken),
        {_, #{active_conns := [{_, Gun, NewToken}]}} = sys:get_state(Pid)
    end).

reconnect(Config) ->
    with_connection(Config, fun(Name, Pid) ->
        {ok, Gun, _} = eetcd_conn:round_robin_select(Name),
        gun:close(Gun),
        await_reconnect(Name, Gun, 100),
        ?assert(is_process_alive(Pid)),
        check_connection(Name)
    end).

endpoint_status(Config) ->
    Endpoint = proplists:get_value(endpoint, Config),
    {ok, #{leader := Leader}} = eetcd_maintenance:status(Endpoint, credentials("root")),
    ?assert(Leader > 0).

reject_bad_credentials(Config) ->
    Endpoint = proplists:get_value(endpoint, Config),
    ?assertMatch({error, _}, eetcd:open(make_ref(), [Endpoint],
        [{name, "root"}, {password, "wrong-password"}])),
    Anonymous = make_ref(),
    case proplists:get_value(version, Config) of
        <<"3.5.", _/binary>> ->
            %% Older Status permits anonymous initialization; KV still enforces auth.
            {ok, _} = eetcd:open(Anonymous, [Endpoint]),
            try
                ?assertMatch({error, _}, eetcd_kv:get(Anonymous, <<"auth-test/key">>))
            after
                eetcd:close(Anonymous)
            end;
        _ ->
            ?assertMatch({error, _}, eetcd:open(Anonymous, [Endpoint]))
    end.

with_connection(Config, Fun) ->
    Name = make_ref(),
    Endpoint = proplists:get_value(endpoint, Config),
    Options = [{mode, proplists:get_value(mode, Config)}
               | credentials(proplists:get_value(user, Config))],
    {ok, Pid} = eetcd:open(Name, [Endpoint], Options),
    try Fun(Name, Pid)
    after eetcd:close(Name)
    end.

credentials("root") -> [{name, "root"}, {password, "root-password"}];
credentials("app") -> [{name, "app"}, {password, "app-password"}].

check_connection(Name) ->
    check_health(Name),
    {ok, _} = eetcd_kv:put(Name, <<"auth-test/key">>, <<"value">>),
    {ok, #{kvs := [#{value := <<"value">>}]}} = eetcd_kv:get(Name, <<"auth-test/key">>).

check_health(Name) ->
    {ok, Pid} = eetcd_conn:lookup(Name),
    eetcd_conn:check_health(Name),
    %% Calls from this process are ordered after the health-check message.
    {_, #{active_conns := [_ | _]}} = sys:get_state(Pid),
    ok.

await_reconnect(_Name, _OldGun, 0) ->
    ct:fail(reconnect_timeout);
await_reconnect(Name, OldGun, Attempts) ->
    case eetcd_conn:round_robin_select(Name) of
        {ok, Gun, _} when Gun =/= OldGun -> ok;
        _ ->
            timer:sleep(100),
            await_reconnect(Name, OldGun, Attempts - 1)
    end.
