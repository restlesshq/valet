// A made-up pet store, for trying Valet. It stands in for your API: it knows nothing about agents,
// and it accepts one API key. Everything is kept in memory and gone when it stops.

import { createServer } from "node:http";

/** The store's one API key. Paste it on Valet's approval page when the agent sends you there. */
export const DEMO_KEY = "petstore-demo-key";

export const openapi = {
  openapi: "3.1.0",
  info: { title: "Pet Store (test)", version: "1.0.0", description: "A made-up pet store for trying Valet." },
  paths: {
    "/pets": {
      get: {
        operationId: "listPets",
        summary: "List every pet in the store",
        responses: { 200: { description: "The pets" } },
      },
      post: {
        operationId: "addPet",
        summary: "Add a pet to the store",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["name", "species"],
                properties: { name: { type: "string" }, species: { type: "string" } },
              },
            },
          },
        },
        responses: { 201: { description: "The pet that was added" } },
      },
    },
    "/pets/{id}": {
      get: {
        operationId: "getPet",
        summary: "Look up one pet",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "integer" } }],
        responses: { 200: { description: "The pet" }, 404: { description: "No such pet" } },
      },
      delete: {
        operationId: "removePet",
        summary: "Remove a pet from the store",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "integer" } }],
        responses: { 204: { description: "Removed" }, 404: { description: "No such pet" } },
      },
    },
  },
};

const send = (res, status, body) => {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(body === undefined ? "" : JSON.stringify(body));
};

async function readJson(req) {
  let text = "";
  for await (const chunk of req) {
    text += chunk;
    if (text.length > 10_000) throw new Error("too large");
  }
  return JSON.parse(text);
}

/** Start the store. `onCall` is told about every request it receives, with who Valet said was calling. */
export function startPetStore({ port, onCall = () => {} }) {
  const pets = new Map([
    [1, { id: 1, name: "Biscuit", species: "dog" }],
    [2, { id: 2, name: "Miso", species: "cat" }],
    [3, { id: 3, name: "Pickle", species: "parrot" }],
  ]);
  let nextId = 4;

  const server = createServer(async (req, res) => {
    const { pathname } = new URL(req.url ?? "/", "http://petstore.invalid");
    const done = (status, body) => {
      onCall({
        method: req.method,
        path: pathname,
        status,
        agent: req.headers["valet-agent"],
        person: req.headers["valet-person"],
        scopes: req.headers["valet-scopes"],
        requestId: req.headers["x-request-id"],
      });
      send(res, status, body);
    };

    if (req.headers.authorization !== `Bearer ${DEMO_KEY}`) return done(401, { error: "That is not this store's API key." });

    const one = /^\/pets\/(\d+)$/.exec(pathname);
    if (pathname === "/pets" && req.method === "GET") return done(200, { pets: [...pets.values()] });
    if (pathname === "/pets" && req.method === "POST") {
      let given;
      try {
        given = await readJson(req);
      } catch {
        return done(400, { error: "Send a JSON object with a name and a species." });
      }
      if (typeof given?.name !== "string" || typeof given?.species !== "string") {
        return done(400, { error: "A pet needs a name and a species, both text." });
      }
      const pet = { id: nextId++, name: given.name.slice(0, 80), species: given.species.slice(0, 80) };
      pets.set(pet.id, pet);
      return done(201, pet);
    }
    if (one && req.method === "GET") {
      const pet = pets.get(Number(one[1]));
      return pet ? done(200, pet) : done(404, { error: `There is no pet ${one[1]}.` });
    }
    if (one && req.method === "DELETE") {
      return pets.delete(Number(one[1])) ? done(204) : done(404, { error: `There is no pet ${one[1]}.` });
    }
    return done(404, { error: "This store has /pets and /pets/{id}." });
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    // This machine only. Valet is the one way in from outside.
    server.listen(port, "127.0.0.1", () => resolve(server));
  });
}
