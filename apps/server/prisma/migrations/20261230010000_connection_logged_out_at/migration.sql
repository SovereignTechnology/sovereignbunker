-- When the app itself ended the session (NIP-46 `logout`). NULL on every other connection, one the
-- operator revoked included, so the two can be told apart: the web app names it, and a client that
-- logged out can be paired again with a new link, which a client the operator revoked cannot.
-- Additive: existing rows take NULL, so no existing connection changes behaviour.

-- AlterTable
ALTER TABLE "bunker_connections" ADD COLUMN     "logged_out_at" TIMESTAMP(3);
