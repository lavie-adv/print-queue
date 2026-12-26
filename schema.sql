-- Print queue backend (Supabase). Apply once, then set the admin PIN separately (never commit it):
--   insert into public.print_admin (id, pin_hash) values (1, extensions.crypt('<PIN>', extensions.gen_salt('bf')))
--   (first time only; to change it later: update public.print_admin set pin_hash = ... where id = 1)

create table if not exists public.print_requests (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  title text not null check (char_length(title) between 1 and 120),
  requester text not null check (char_length(requester) between 1 and 60),
  contact text check (char_length(contact) <= 120),
  links text[] not null default '{}',
  files text[] not null default '{}',
  notes text check (char_length(notes) <= 1500),
  colors text check (char_length(colors) <= 200),
  size_note text check (char_length(size_note) <= 200),
  qty int not null default 1 check (qty between 1 and 100),
  needed_by date,
  status text not null default 'new' check (status in ('new','queued','making_file','ready','printing','done','on_hold','declined','removed')),
  priority double precision,
  image_url text,
  public_note text check (char_length(public_note) <= 500),
  admin_note text,
  est_hours numeric(6,1),
  done_at timestamptz
);
alter table public.print_requests enable row level security;
revoke all on public.print_requests from anon, authenticated;

create table if not exists public.print_admin (
  id int primary key default 1 check (id = 1),
  pin_hash text not null,
  fails int not null default 0,
  locked_until timestamptz
);
alter table public.print_admin enable row level security;
revoke all on public.print_admin from anon, authenticated;

create or replace function public.print_pin_ok(p_pin text) returns text
language plpgsql volatile security definer set search_path = public, extensions as $$
declare a public.print_admin;
begin
  select * into a from public.print_admin where id = 1 for update;
  if a.locked_until is not null and a.locked_until > now() then return 'Too many wrong tries. Try again in 15 minutes'; end if;
  if a.pin_hash = extensions.crypt(coalesce(p_pin,''), a.pin_hash) then
    if a.fails > 0 or a.locked_until is not null then
      update public.print_admin set fails = 0, locked_until = null where id = 1;
    end if;
    return null;
  end if;
  update public.print_admin set
    locked_until = case when a.fails + 1 >= 5 then now() + interval '15 minutes' end,
    fails = case when a.fails + 1 >= 5 then 0 else a.fails + 1 end
  where id = 1;
  return 'Wrong PIN';
end $$;
revoke all on function public.print_pin_ok(text) from public, anon, authenticated;

-- Public board: everything except contact + private note
create or replace function public.print_board() returns jsonb
language sql stable security definer set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object(
    'id', id, 'created_at', created_at, 'updated_at', updated_at, 'title', title,
    'requester', requester, 'links', links, 'files', files, 'notes', notes,
    'colors', colors, 'size_note', size_note, 'qty', qty, 'needed_by', needed_by,
    'status', status, 'priority', priority, 'image_url', image_url,
    'public_note', public_note, 'est_hours', est_hours, 'done_at', done_at
  ) order by priority nulls last, created_at), '[]'::jsonb)
  from public.print_requests
  where status <> 'removed'
    and not (status = 'done' and done_at < now() - interval '90 days')
    and not (status = 'declined' and updated_at < now() - interval '14 days');
$$;

create or replace function public.print_submit(p jsonb) returns bigint
language plpgsql security definer set search_path = public as $$
declare v_links text[]; v_files text[]; v_id bigint; l text;
begin
  if (select count(*) from public.print_requests where created_at > now() - interval '10 minutes') >= 15 then
    raise exception 'Too many requests right now, try again in a few minutes';
  end if;
  select coalesce(array_agg(trim(x)), '{}') into v_links
    from jsonb_array_elements_text(coalesce(p->'links','[]'::jsonb)) x where trim(x) <> '';
  select coalesce(array_agg(x), '{}') into v_files
    from jsonb_array_elements_text(coalesce(p->'files','[]'::jsonb)) x;
  if cardinality(v_links) > 5 or cardinality(v_files) > 5 then raise exception 'Max 5 links and 5 files'; end if;
  foreach l in array v_links loop
    if l !~* '^https?://' or char_length(l) > 600 then raise exception 'Links must start with https://'; end if;
  end loop;
  foreach l in array v_files loop
    if l !~ '^uploads/[A-Za-z0-9._/-]+$' then raise exception 'Bad file path'; end if;
  end loop;
  if cardinality(v_links) = 0 and cardinality(v_files) = 0 and coalesce(trim(p->>'notes'),'') = '' then
    raise exception 'Add a link, a file, or a description';
  end if;
  insert into public.print_requests (title, requester, contact, links, files, notes, colors, size_note, qty, needed_by)
  values (trim(p->>'title'), trim(p->>'requester'), nullif(trim(p->>'contact'),''), v_links, v_files,
          nullif(trim(p->>'notes'),''), nullif(trim(p->>'colors'),''), nullif(trim(p->>'size_note'),''),
          greatest(1, least(100, coalesce(nullif(p->>'qty','')::int, 1))), nullif(p->>'needed_by','')::date)
  returning id into v_id;
  return v_id;
end $$;

create or replace function public.print_admin_list(p_pin text) returns jsonb
language plpgsql volatile security definer set search_path = public as $$
declare e text := public.print_pin_ok(p_pin);
begin
  if e is not null then return jsonb_build_object('error', e); end if;
  return (select coalesce(jsonb_agg(to_jsonb(r) order by priority nulls last, created_at), '[]'::jsonb)
          from public.print_requests r
          where status <> 'removed' and not (status = 'done' and done_at < now() - interval '90 days'));
end $$;

create or replace function public.print_admin_update(p_pin text, p_id bigint, p jsonb) returns jsonb
language plpgsql security definer set search_path = public as $$
declare v_status text; e text := public.print_pin_ok(p_pin);
begin
  if e is not null then return jsonb_build_object('error', e); end if;
  v_status := p->>'status';
  update public.print_requests set
    status      = coalesce(v_status, status),
    priority    = case when p ? 'priority' then (p->>'priority')::double precision
                       when v_status = 'queued' and priority is null then coalesce((select max(priority) from public.print_requests), 0) + 1
                       else priority end,
    title       = coalesce(nullif(trim(p->>'title'),''), title),
    public_note = case when p ? 'public_note' then nullif(trim(p->>'public_note'),'') else public_note end,
    admin_note  = case when p ? 'admin_note' then nullif(trim(p->>'admin_note'),'') else admin_note end,
    est_hours   = case when p ? 'est_hours' then nullif(p->>'est_hours','')::numeric else est_hours end,
    image_url   = case when p ? 'image_url' then nullif(trim(p->>'image_url'),'') else image_url end,
    done_at     = case when v_status = 'done' then now() when v_status is not null then null else done_at end,
    updated_at  = now()
  where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

-- soft remove (status 'removed' is hidden everywhere)
create or replace function public.print_admin_remove(p_pin text, p_id bigint) returns jsonb
language plpgsql security definer set search_path = public as $$
declare e text := public.print_pin_ok(p_pin);
begin
  if e is not null then return jsonb_build_object('error', e); end if;
  update public.print_requests set status = 'removed', updated_at = now() where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

revoke all on function public.print_board() from public;
revoke all on function public.print_submit(jsonb) from public;
revoke all on function public.print_admin_list(text) from public;
revoke all on function public.print_admin_update(text, bigint, jsonb) from public;
revoke all on function public.print_admin_remove(text, bigint) from public;
grant execute on function public.print_board() to anon, authenticated;
grant execute on function public.print_submit(jsonb) to anon, authenticated;
grant execute on function public.print_admin_list(text) to anon, authenticated;
grant execute on function public.print_admin_update(text, bigint, jsonb) to anon, authenticated;
grant execute on function public.print_admin_remove(text, bigint) to anon, authenticated;

-- Uploads: public-read bucket, 50 MB per file, print/image file types only, max 60 uploads a day (no list/overwrite/delete)
insert into storage.buckets (id, name, public, file_size_limit)
values ('print-uploads', 'print-uploads', true, 52428800)
on conflict (id) do nothing;

create or replace function public.print_uploads_today() returns int
language sql stable security definer set search_path = storage, public as $$
  select count(*)::int from storage.objects where bucket_id = 'print-uploads' and created_at > now() - interval '1 day';
$$;
revoke all on function public.print_uploads_today() from public;
grant execute on function public.print_uploads_today() to anon, authenticated;

create policy "print uploads insert" on storage.objects for insert to anon, authenticated
  with check (
    bucket_id = 'print-uploads'
    and (storage.foldername(name))[1] = 'uploads'
    and name ~* '\.(stl|3mf|step|stp|obj|zip|png|jpe?g|webp|heic|gif)$'
    and public.print_uploads_today() < 60
  );
