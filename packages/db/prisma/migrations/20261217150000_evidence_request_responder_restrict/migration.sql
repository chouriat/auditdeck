-- A NULL requestedFromUserId means "open to every responder on the audit", so
-- ON DELETE SET NULL would silently widen a private request's audience if the
-- addressee's User row were ever deleted. Fail closed instead (DECISIONS.md, Task 7.1).
ALTER TABLE "EvidenceRequest" DROP CONSTRAINT "EvidenceRequest_requestedFromUserId_fkey";

ALTER TABLE "EvidenceRequest" ADD CONSTRAINT "EvidenceRequest_requestedFromUserId_fkey" FOREIGN KEY ("requestedFromUserId") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
