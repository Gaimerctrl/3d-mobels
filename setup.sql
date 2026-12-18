-- ============================================================
-- 3D Models Shop: схема бази для Supabase (SQL Editor -> Run)
-- Ролі: creator (створювач), manager (менеджер), developer (девелопер)
-- ============================================================

-- 1. Профілі та ролі -----------------------------------------
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  role text not null default 'none'
    check (role in ('none','creator','manager','developer')),
  created_at timestamptz not null default now()
);

-- новий користувач автоматично отримує профіль з роллю 'none'
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles(id, email) values (new.id, new.email)
  on conflict (id) do nothing;
  return new;
end $$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- роль поточного користувача (security definer, щоб RLS не зациклювався)
create or replace function public.current_role_name()
returns text language sql stable security definer set search_path = public as $$
  select role from public.profiles where id = auth.uid()
$$;

-- 2. Товари --------------------------------------------------
create table if not exists public.products (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  description text,
  price numeric(10,2) not null default 0 check (price >= 0),
  category text,
  image_url text,
  status text not null default 'draft'
    check (status in ('draft','review','published','archived')),
  creator_id uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now()
);

-- файл моделі окремо, щоб його не бачили відвідувачі
create table if not exists public.product_files (
  product_id uuid primary key references public.products(id) on delete cascade,
  file_url text
);

-- 3. Замовлення ----------------------------------------------
create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  customer_name text not null,
  contact text not null,
  note text,
  total numeric(10,2) not null default 0,
  status text not null default 'new'
    check (status in ('new','paid','done','cancelled')),
  created_at timestamptz not null default now()
);

create table if not exists public.order_items (
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null references public.orders(id) on delete cascade,
  product_id uuid references public.products(id) on delete set null,
  title text not null,
  price numeric(10,2) not null
);

-- створення замовлення з магазину: ціни рахуються на сервері
create or replace function public.create_order(
  p_name text, p_contact text, p_note text, p_ids uuid[]
) returns uuid language plpgsql security definer set search_path = public as $$
declare
  oid uuid := gen_random_uuid();
  n int; tot numeric;
begin
  if coalesce(trim(p_name),'') = '' or coalesce(trim(p_contact),'') = '' then
    raise exception 'Вкажіть імʼя та контакт';
  end if;
  select count(*), coalesce(sum(price),0) into n, tot
    from products where id = any(p_ids) and status = 'published';
  if n = 0 then raise exception 'Порожнє замовлення'; end if;
  insert into orders(id, customer_name, contact, note, total)
    values (oid, left(trim(p_name),120), left(trim(p_contact),200), left(p_note,1000), tot);
  insert into order_items(order_id, product_id, title, price)
    select oid, id, title, price from products
    where id = any(p_ids) and status = 'published';
  return oid;
end $$;
grant execute on function public.create_order(text,text,text,uuid[]) to anon, authenticated;

-- 4. RLS -----------------------------------------------------
alter table public.profiles      enable row level security;
alter table public.products      enable row level security;
alter table public.product_files enable row level security;
alter table public.orders        enable row level security;
alter table public.order_items   enable row level security;

-- profiles
drop policy if exists profiles_read on public.profiles;
create policy profiles_read on public.profiles for select to authenticated
  using (id = auth.uid() or public.current_role_name() = 'developer');
drop policy if exists profiles_update on public.profiles;
create policy profiles_update on public.profiles for update to authenticated
  using (public.current_role_name() = 'developer')
  with check (public.current_role_name() = 'developer');

-- products
drop policy if exists products_public_read on public.products;
create policy products_public_read on public.products for select to anon, authenticated
  using (status = 'published');
drop policy if exists products_staff_read on public.products;
create policy products_staff_read on public.products for select to authenticated
  using (
    public.current_role_name() in ('manager','developer')
    or (public.current_role_name() = 'creator' and creator_id = auth.uid())
  );
drop policy if exists products_insert on public.products;
create policy products_insert on public.products for insert to authenticated
  with check (
    public.current_role_name() in ('manager','developer')
    or (public.current_role_name() = 'creator' and creator_id = auth.uid()
        and status in ('draft','review'))
  );
drop policy if exists products_update on public.products;
create policy products_update on public.products for update to authenticated
  using (
    public.current_role_name() in ('manager','developer')
    or (public.current_role_name() = 'creator' and creator_id = auth.uid())
  )
  with check (
    public.current_role_name() in ('manager','developer')
    or (public.current_role_name() = 'creator' and creator_id = auth.uid()
        and status in ('draft','review'))
  );
drop policy if exists products_delete on public.products;
create policy products_delete on public.products for delete to authenticated
  using (
    public.current_role_name() = 'developer'
    or (public.current_role_name() = 'creator' and creator_id = auth.uid()
        and status = 'draft')
  );

-- product_files (бачать лише персонал)
drop policy if exists pfiles_all on public.product_files;
create policy pfiles_all on public.product_files for all to authenticated
  using (
    public.current_role_name() in ('manager','developer')
    or exists (select 1 from public.products p
               where p.id = product_id and p.creator_id = auth.uid()
                 and public.current_role_name() = 'creator')
  )
  with check (
    public.current_role_name() in ('manager','developer')
    or exists (select 1 from public.products p
               where p.id = product_id and p.creator_id = auth.uid()
                 and public.current_role_name() = 'creator')
  );

-- orders
drop policy if exists orders_read on public.orders;
create policy orders_read on public.orders for select to authenticated
  using (public.current_role_name() in ('manager','developer'));
drop policy if exists orders_update on public.orders;
create policy orders_update on public.orders for update to authenticated
  using (public.current_role_name() in ('manager','developer'))
  with check (public.current_role_name() in ('manager','developer'));
drop policy if exists orders_delete on public.orders;
create policy orders_delete on public.orders for delete to authenticated
  using (public.current_role_name() = 'developer');

-- order_items: менеджер/девелопер бачать усе, створювач лише свої товари
drop policy if exists items_read on public.order_items;
create policy items_read on public.order_items for select to authenticated
  using (
    public.current_role_name() in ('manager','developer')
    or (public.current_role_name() = 'creator' and exists (
          select 1 from public.products p
          where p.id = product_id and p.creator_id = auth.uid()))
  );

-- створювач бачить замовлення, у яких є його товари (для дати/статусу продажів)
drop policy if exists orders_creator_read on public.orders;
create policy orders_creator_read on public.orders for select to authenticated
  using (
    public.current_role_name() = 'creator' and exists (
      select 1 from public.order_items i
      join public.products p on p.id = i.product_id
      where i.order_id = orders.id and p.creator_id = auth.uid())
  );

-- 5. Сховище для зображень -----------------------------------
insert into storage.buckets (id, name, public)
values ('product-images', 'product-images', true)
on conflict (id) do nothing;

drop policy if exists "images public read" on storage.objects;
create policy "images public read" on storage.objects for select
  using (bucket_id = 'product-images');
drop policy if exists "images staff upload" on storage.objects;
create policy "images staff upload" on storage.objects for insert to authenticated
  with check (bucket_id = 'product-images'
              and public.current_role_name() in ('creator','manager','developer'));
drop policy if exists "images staff delete" on storage.objects;
create policy "images staff delete" on storage.objects for delete to authenticated
  using (bucket_id = 'product-images'
         and public.current_role_name() in ('manager','developer'));

-- 6. ПЕРШИЙ ДЕВЕЛОПЕР ----------------------------------------
-- Спочатку зареєструйся в адмінці (вона створить акаунт), потім виконай,
-- підставивши свій email:
--
-- update public.profiles set role = 'developer' where email = 'ТВІЙ@EMAIL';
