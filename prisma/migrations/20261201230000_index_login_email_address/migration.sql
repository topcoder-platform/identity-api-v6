CREATE INDEX CONCURRENTLY "email_lower_address_idx" ON "identity"."email" (lower("address"));
