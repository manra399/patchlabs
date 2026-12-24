"""PL-047 in the free RLS check: a payment webhook writes paid state with the service role, and a user policy lets
people write it too. Same cases as patchlabs-cli 0.13.0's tests/test_rls_paid.py, plus the GitHub read."""
import paidstate
import rls
from helpers import STATE
from test_rls import setup_repo

WEBHOOK = """
import { createClient } from "npm:@supabase/supabase-js@2";
const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
// paddle transaction.completed
await supabase.from("profiles").update({ membership_tier: "pro", updated_at: new Date() }).eq("id", userId);
await supabase.from("subscriptions").upsert({ user_id: userId, status: "active", current_period_end: end });
"""
TABLES = """
create table public.profiles (id uuid primary key, display_name text, membership_tier text default 'free', updated_at timestamptz);
alter table public.profiles enable row level security;
create table public.subscriptions (id uuid primary key, user_id uuid, status text, current_period_end timestamptz);
alter table public.subscriptions enable row level security;
create policy "own sub read" on public.subscriptions for select to authenticated using (auth.uid() = user_id);
"""
OWN_UPDATE = ('create policy "Users update own profile" on public.profiles for update to authenticated '
              'using (auth.uid() = id) with check (auth.uid() = id);')


def run(sql, webhook=WEBHOOK, fn="payments-webhook"):
    paid = paidstate.webhook_writes({fn: [(f"supabase/functions/{fn}/index.ts", webhook)]})
    raw = rls.analyze([("supabase/migrations/1_init.sql", TABLES + sql)], paid_writes=paid)[1]
    return paid, [f for f in raw if f["id"] == "PL-047"]


def test_webhook_writes_are_read():
    paid, _ = run("")
    assert sorted(paid) == ["profiles", "subscriptions"]
    assert "membership_tier" in paid["profiles"]["cols"] and "status" in paid["subscriptions"]["cols"]


def test_owner_update_on_paid_column_is_high():
    _, f = run(OWN_UPDATE)
    assert [(x["severity"], x["table"]) for x in f] == [("high", "profiles")]
    assert "membership_tier" in f[0]["detail"] and f[0]["title"] == rls.TITLES["PL-047"]


def test_user_insert_on_subscriptions_unpinned():
    _, f = run('create policy "own sub insert" on public.subscriptions for insert to authenticated with check (auth.uid() = user_id);')
    assert [x["table"] for x in f] == ["subscriptions"]


def test_insert_pinned_to_pending_is_quiet():
    _, f = run("create policy p on public.subscriptions for insert to authenticated "
               "with check (auth.uid() = user_id and status = 'pending');")
    assert f == []


def test_anon_policy_is_critical():
    _, f = run("create policy p on public.profiles for update using (true);")
    assert [x["severity"] for x in f] == ["critical"]


def test_revoke_is_a_guard():
    _, f = run(OWN_UPDATE + " revoke update on public.profiles from authenticated; "
               "grant update (display_name) on public.profiles to authenticated;")
    assert f == []


def test_revoke_that_leaves_signed_in_users_writing_is_not_a_guard():
    for extra in (" revoke all on public.profiles from anon;",
                  " revoke all on public.profiles from anon, authenticated; grant select, update on public.profiles to authenticated;",
                  " revoke insert on public.profiles from authenticated;"):
        _, f = run(OWN_UPDATE + extra)
        assert [x["table"] for x in f] == ["profiles"], extra


def test_trigger_on_paid_column_is_a_guard():
    _, f = run(OWN_UPDATE + """
create function public.keep_tier() returns trigger language plpgsql as $$
begin
  if auth.role() <> 'service_role' then new.membership_tier := old.membership_tier; end if;
  return new;
end $$;
create trigger keep_tier before update on public.profiles for each row execute function public.keep_tier();""")
    assert f == []


KEEP_TIER = """
create function public.keep_tier() returns trigger language plpgsql as $$
begin
  if auth.role() <> 'service_role' then new.membership_tier := old.membership_tier; end if;
  return new;
end $$;
create trigger keep_tier before {} on public.profiles for each row execute function public.keep_tier();
create policy "own insert" on public.profiles for insert to authenticated with check (auth.uid() = id);"""
SEED = """
create function public.handle_new_user() returns trigger language plpgsql security definer as $$
begin insert into public.profiles (id) values (new.id); return new; end $$;"""


def test_update_only_trigger_leaves_insert_open():
    f = run(OWN_UPDATE + KEEP_TIER.format("update"))[1]
    assert [x["table"] for x in f] == ["profiles"] and "insert rows" in f[0]["detail"]
    assert run(OWN_UPDATE + KEEP_TIER.format("insert or update"))[1] == []


def test_update_only_trigger_is_enough_when_sign_up_makes_the_row():
    sql = OWN_UPDATE + KEEP_TIER.format("update") + SEED
    assert run(sql)[1] == []
    assert len(run(sql + ' create policy "own delete" on public.profiles for delete to authenticated using (auth.uid() = id);')[1]) == 1


def test_updated_at_trigger_is_not_a_guard():
    _, f = run(OWN_UPDATE + """
create function public.touch() returns trigger language plpgsql as $$ begin new.updated_at := now(); return new; end $$;
create trigger touch before update on public.profiles for each row execute function public.touch();""")
    assert len(f) == 1


def test_service_role_and_admin_policies_are_quiet():
    _, f = run("create policy \"Service role can manage subscriptions\" on public.subscriptions for all "
               "using (auth.role() = 'service_role'); "
               "create policy \"Admins update profiles\" on public.profiles for update to authenticated "
               "using (public.has_role(auth.uid(), 'admin')) with check (public.has_role(auth.uid(), 'admin'));")
    assert f == []


def test_non_payment_function_and_no_service_role_are_ignored():
    assert run(OWN_UPDATE, fn="send-welcome-email")[1] == []
    assert run(OWN_UPDATE, webhook=WEBHOOK.replace("SUPABASE_SERVICE_ROLE_KEY", "SUPABASE_ANON_KEY"))[1] == []


def test_status_on_ordinary_table_is_not_paid():
    assert paidstate.paid_columns("messages", {"status", "body"}, []) == set()
    assert paidstate.paid_columns("orders", {"status", "note"}, []) == {"status"}


def test_endpoint_reads_webhook_from_github(client):
    setup_repo({"001.sql": TABLES + OWN_UPDATE})
    STATE.trees["acme/shop"] = {"supabase/functions/payments-webhook/index.ts": WEBHOOK,
                                "supabase/functions/send-email/index.ts": WEBHOOK,
                                "apps/other/supabase/functions/stripe-webhook/index.ts": WEBHOOK}
    d = client.post("/tools/rls-check", json={"repo": "acme/shop"}).json()
    f = [x for x in d["findings"] if x["id"] == "PL-047"]
    assert [(x["table"], x["severity"]) for x in f] == [("profiles", "high")]
    assert "supabase/functions/payments-webhook/index.ts" in f[0]["detail"]
    raw = [c for c in STATE.calls if c.startswith("/raw/") and "/functions/" in c]
    assert len(raw) == 1 and "payments-webhook" in raw[0]  # only the webhook-named function beside these migrations


def test_endpoint_without_functions_is_unchanged(client):
    setup_repo({"001.sql": TABLES + OWN_UPDATE})
    d = client.post("/tools/rls-check", json={"repo": "acme/shop"}).json()
    assert not [x for x in d["findings"] if x["id"] == "PL-047"]
