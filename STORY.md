# Ticket 3: Metadata

The credential from Ticket 2 reused itself in one more place: a
vendor-invoice preview tool, the kind of internal app nobody
remembers commissioning. It fetches a URL you give it and shows you
the result — which is exactly the problem Dana's ticket describes.

Its `/fetch` proxy will reach anywhere you point it, including the
one address a cloud instance trusts without asking twice: its own
metadata service. Pivoting through it steals a role's temporary
credentials, which unlock a small internal secrets store holding one
more password.

Dana's note: "Somebody built a feature. Nobody asked what it could
reach." SSH is next, and it isn't the last time this game reuses that
exact mistake — Ticket 4 is already in the queue.
