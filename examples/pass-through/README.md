# Try pass-through

One command starts a made-up pet store and puts Valet in front of it in pass-through mode: a caller sends the store's own API key, and Valet sends it on unchanged.

```sh
npm install
npm run try:proxy
```

It prints four calls to try with `curl`, and then one line for each call as it happens:

- **With no key,** Valet answers `401` with `api_key_required`, and says what to ask the person for and where to put it.
- **With the store's key,** `petstore-demo-key`, the call is sent on and the store answers.
- **With a wrong key,** the store's own refusal comes back as the store wrote it.
- **`/openapi.json`** is the store's document with `servers` pointed at Valet, and the store's own way of signing in left as it was.

To have it make the calls itself and stop, which is a quick way to see that a change still works:

```sh
npm run try:proxy -- --check
```

## What to know

- **Nothing is kept,** and the key least of all. Valet reads it off each call, sends it to the store, and writes down only its last four characters.
- **Calls are capped** at 60 a minute for each caller, by a `limitCall` a few lines long. Pass-through will not start without one, or without `passThrough: { unlimited: true }` to say there is none.
- **The store is on this machine,** so the example sets `upstream.allowPrivateNetwork`. Without it, a pass-through Valet refuses to call any private address.
- **Ports:** Valet on 8789 and the pet store on 8790. Change them with `VALET_PORT` and `PETSTORE_PORT`.

## The files

- `proxy.mjs` starts both and prints what happens. Its `createValet` call is the whole setup.
- `../try/petstore.mjs` is the pet store: an ordinary API with one key.

The main README covers pass-through under "Passing the caller's own key through".
