# Print Queue

Friends & family 3D print request board. Single static page (`index.html`) on GitHub Pages, backed by Supabase RPCs (`schema.sql`).

- Anyone with the link: submit a request (links and/or files), see the board.
- Admin (footer "Lavie" + PIN): move cards, order "Up next", notes, contact info.
- `?mock=1` runs on built-in sample data (mock PIN 1234) for local previews.
- The public key in the page is Supabase's anon key; it can only call the `print_*` functions.
