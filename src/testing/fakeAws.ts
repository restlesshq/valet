import { constants, createCipheriv, createDecipheriv, generateKeyPairSync, privateEncrypt, randomBytes } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import { CreateTableCommand, DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { KMSClient } from "@aws-sdk/client-kms";
// @ts-expect-error dynalite ships no types.
import dynalite from "dynalite";

const credentials = { accessKeyId: "test", secretAccessKey: "test" };
const listen = (server: Server) =>
  new Promise<string>((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${(server.address() as AddressInfo).port}`)),
  );

/** A local DynamoDB with one empty table of the shape the deploy template creates. */
export async function startDynamo(table = "valet") {
  const server: Server = dynalite({ createTableMs: 0 });
  const client = new DynamoDBClient({ endpoint: await listen(server), region: "us-east-1", credentials });
  await client.send(
    new CreateTableCommand({
      TableName: table,
      BillingMode: "PAY_PER_REQUEST",
      AttributeDefinitions: [
        { AttributeName: "pk", AttributeType: "S" },
        { AttributeName: "sk", AttributeType: "S" },
      ],
      KeySchema: [
        { AttributeName: "pk", KeyType: "HASH" },
        { AttributeName: "sk", KeyType: "RANGE" },
      ],
    }),
  );
  return { client, table, stop: () => new Promise<void>((resolve) => (client.destroy(), server.close(() => resolve()))) };
}

// The ASN.1 prefix that goes before a SHA-256 digest in a PKCS #1 v1.5 signature.
const SHA256_DIGEST_INFO = Buffer.from("3031300d060960864801650304020105000420", "hex");

/** A stand-in for AWS KMS that speaks its wire protocol, with one signing key and one encryption key. */
export async function startKms() {
  const signing = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const secret = randomBytes(32);
  const calls: string[] = [];
  /** Every encryption context received, as AWS would log it. */
  const contexts: Record<string, string>[] = [];
  const signingKeyId = "11111111-1111-1111-1111-111111111111";
  const encryptionKeyId = "22222222-2222-2222-2222-222222222222";

  const operations: Record<string, (input: any) => unknown> = {
    GetPublicKey: () => ({
      KeyId: signingKeyId,
      KeySpec: "RSA_2048",
      KeyUsage: "SIGN_VERIFY",
      PublicKey: signing.publicKey.export({ format: "der", type: "spki" }).toString("base64"),
    }),
    Sign: (input) => {
      if (input.KeyId !== signingKeyId || input.MessageType !== "DIGEST") throw new Error("ValidationException");
      if (input.SigningAlgorithm !== "RSASSA_PKCS1_V1_5_SHA_256") throw new Error("ValidationException");
      const digest = Buffer.from(input.Message, "base64");
      const signature = privateEncrypt(
        { key: signing.privateKey, padding: constants.RSA_PKCS1_PADDING },
        Buffer.concat([SHA256_DIGEST_INFO, digest]),
      );
      return { KeyId: signingKeyId, SigningAlgorithm: input.SigningAlgorithm, Signature: signature.toString("base64") };
    },
    Encrypt: (input) => {
      if (input.KeyId !== encryptionKeyId) throw new Error("NotFoundException");
      contexts.push(input.EncryptionContext ?? {});
      const iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", secret, iv);
      // The encryption context is bound in, as KMS does, so the same one is needed to decrypt.
      cipher.setAAD(Buffer.from(JSON.stringify(input.EncryptionContext ?? {})));
      const body = Buffer.concat([cipher.update(Buffer.from(input.Plaintext, "base64")), cipher.final()]);
      return { KeyId: encryptionKeyId, CiphertextBlob: Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64") };
    },
    Decrypt: (input) => {
      if (input.KeyId !== encryptionKeyId) throw new Error("IncorrectKeyException");
      contexts.push(input.EncryptionContext ?? {});
      const blob = Buffer.from(input.CiphertextBlob, "base64");
      const decipher = createDecipheriv("aes-256-gcm", secret, blob.subarray(0, 12));
      decipher.setAAD(Buffer.from(JSON.stringify(input.EncryptionContext ?? {})));
      decipher.setAuthTag(blob.subarray(12, 28));
      const plaintext = Buffer.concat([decipher.update(blob.subarray(28)), decipher.final()]);
      return { KeyId: encryptionKeyId, Plaintext: plaintext.toString("base64") };
    },
  };

  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const operation = String(req.headers["x-amz-target"] ?? "").replace("TrentService.", "");
    calls.push(operation);
    try {
      const result = operations[operation]!(JSON.parse(raw || "{}"));
      res.writeHead(200, { "content-type": "application/x-amz-json-1.1" });
      res.end(JSON.stringify(result));
    } catch (error) {
      res.writeHead(400, { "content-type": "application/x-amz-json-1.1" });
      res.end(JSON.stringify({ __type: error instanceof Error ? error.message : "InvalidCiphertextException" }));
    }
  });
  const client = new KMSClient({ endpoint: await listen(server), region: "us-east-1", credentials, maxAttempts: 1 });
  return {
    client,
    calls,
    contexts,
    signingKeyId,
    encryptionKeyId,
    stop: () => new Promise<void>((resolve) => (client.destroy(), server.close(() => resolve()))),
  };
}
