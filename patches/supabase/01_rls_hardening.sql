-- ============================================================================
-- Supabase Row Level Security (RLS) Production Hardening Template
-- Mitigates CVE-2025-48757 style public table data leaks in Lovable/Bolt apps
-- ============================================================================

-- 1. Diagnostic query: list every public table with RLS disabled
SELECT schemaname, tablename
FROM pg_tables
WHERE schemaname = 'public'
  AND rowsecurity = FALSE
ORDER BY tablename;

-- 2. Enable and FORCE RLS on tenant-owned tables (example: orders & invoices)
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.orders FORCE ROW LEVEL SECURITY;

-- 3. Revoke default anonymous write privileges
REVOKE INSERT, UPDATE, DELETE ON public.orders FROM anon;

-- 4. Drop dangerous AI-generated wildcard policies (if present)
DROP POLICY IF EXISTS "Enable read access for all users" ON public.orders;
DROP POLICY IF EXISTS "Allow all" ON public.orders;

-- 5. Least-privilege tenant-scoped policies using auth.uid()
CREATE POLICY "orders_select_own"
ON public.orders
FOR SELECT
TO authenticated
USING (auth.uid() = user_id);

CREATE POLICY "orders_insert_own"
ON public.orders
FOR INSERT
TO authenticated
WITH CHECK (auth.uid() = user_id);

CREATE POLICY "orders_update_own"
ON public.orders
FOR UPDATE
TO authenticated
USING (auth.uid() = user_id)
WITH CHECK (auth.uid() = user_id);

-- 6. Index the RLS filter column to prevent full table scans under load
CREATE INDEX IF NOT EXISTS idx_orders_user_id ON public.orders (user_id);
