// Authenticates against the users collection.
async function findUser(db, body) {
  return db.collection("users").findOne({
    email: body.email,
    password: body.password,
  });
}

module.exports = { findUser };
