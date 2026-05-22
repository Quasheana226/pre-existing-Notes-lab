
// Schema  → describes the fields and validation rules for every User document.
// model   → compiles a Schema into a class we use to query/create/update MongoDB.
import { Schema, model } from 'mongoose';

// bcrypt automatically salts + hashes passwords so identical passwords produce
// different stored values — protecting users if the database is ever leaked.
import bcrypt from 'bcrypt';



// Mongoose validates these rules BEFORE touching the database, so any route
// that saves a user gets the same guarantees automatically.
const userSchema = new Schema({
  username: {
    type: String,
    required: true,
    unique: true,   // enforced by a MongoDB index, not just app-level logic
    trim: true,     // strip accidental whitespace so " Alice" === "Alice"
  },
  email: {
    type: String,
    required: true,
    unique: true,
    match: [/.+@.+\..+/, 'Must use a valid email address'], // basic format check
  },
  password: {
    type: String,
    required: true,
    minlength: 5,   // checked against the plain-text value BEFORE hashing
  },
});



// Fires on every save (create or update). We skip re-hashing when the password
// hasn't changed — otherwise updating an unrelated field would hash an already-
// hashed value and break future logins.
//
// Must use a regular function (not arrow) so `this` refers to the document.
userSchema.pre('save', async function (next) {
  if (this.isNew || this.isModified('password')) {
    // saltRounds = 10 means 2^10 hashing iterations — slow enough to resist
    // brute-force attacks, fast enough not to noticeably delay a single login.
    this.password = await bcrypt.hash(this.password, 10);
  }
  next(); // tell Mongoose to continue with the save
});

// Called on a retrieved document: foundUser.isCorrectPassword('abc123')
// bcrypt.compare() re-hashes the candidate with the stored salt and does a
// constant-time comparison — preventing timing attacks.
userSchema.methods.isCorrectPassword = async function (password) {
  return bcrypt.compare(password, this.password);
};


// model('User', ...) registers the model and maps it to the 'users' collection.
// We export the compiled Model (not the Schema) — callers need it to query data.
const User = model('User', userSchema);

export default User;
