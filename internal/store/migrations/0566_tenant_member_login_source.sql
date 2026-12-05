-- SPDX-License-Identifier: BUSL-1.1
-- The browser login method a member's record is bound to (C0065). NULL means
-- unbound: the next sign-in for that subject binds it. A session from another
-- method does not receive the member's roles. Offboarding clears the binding.
ALTER TABLE tenant_members ADD COLUMN login_source text;
