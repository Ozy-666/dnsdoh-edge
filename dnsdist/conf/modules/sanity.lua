-- Query sanity: the first query rule. Native selector only, no per-packet Lua.
-- QDCOUNT > 1 is a FORMERR for OPCODE QUERY (RFC 9619). dnsdist parses only the first question and would forward
-- such a message, so non-DNS bytes on a TCP listener that happen to frame as a query would reach the backend.
-- Dropped rather than answered: a policy choice, not a size fix. RFC 9619 section 4 says filtering middleboxes SHOULD
-- answer FORMERR, and dnsdist's own FORMERR reply is the header plus the first question, smaller than the query.
-- QDCOUNT = 0 never matches (minimum 2): dnsdist answers it NOTIMP itself.
addAction(RecordsCountRule(0, 2, 65535), DropAction())
