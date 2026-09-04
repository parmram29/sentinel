const { MongoClient } = require("mongodb");

// Migration runner for the customer profile collection.
const uri = "mongodb+srv://migrator:T4nB8vJ3wL6hD5sG@cluster0.acme.mongodb.net/profiles";

async function run() {
  const client = new MongoClient(uri);
  await client.connect();
  return client.db("profiles").collection("customers");
}

module.exports = { run };
