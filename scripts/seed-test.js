const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path');

const dbPath = process.env.APP_DB || path.join(__dirname, '..', 'test_ci.db');
const db = new Database(dbPath);

function md5(str) {
  return crypto.createHash('md5').update(str).digest('hex');
}

db.exec(`
  DROP TABLE IF EXISTS claims;
  DROP TABLE IF EXISTS users;

  CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL
  );

  CREATE TABLE claims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    merchant TEXT NOT NULL,
    amount REAL NOT NULL,
    note TEXT,
    receipt TEXT,
    status TEXT NOT NULL
  );
`);

const insertUser = db.prepare('INSERT INTO users (id, username, password, name, role) VALUES (?, ?, ?, ?, ?)');
insertUser.run(1, 'alice', md5('AlicePass123!'), 'Alice Staff', 'staff');
insertUser.run(2, 'bob', md5('BobPass123!'), 'Bob Staff', 'staff');
insertUser.run(3, 'admin', md5('AdminPass123!'), 'System Admin', 'admin');

const insertClaim = db.prepare('INSERT INTO claims (id, user_id, merchant, amount, note, receipt, status) VALUES (?, ?, ?, ?, ?, ?, ?)');
insertClaim.run(1, 1, 'Aer Lingus', 245.50, 'CONFIDENTIAL_ALICE_FLIGHT_REF_991', 'flight.pdf', 'pending');
insertClaim.run(2, 2, 'Hilton Dublin', 180.00, 'CONFIDENTIAL_BOB_HOTEL_REF_882', 'hotel.pdf', 'approved');

console.log(`Seeded deterministic test database at ${dbPath}`);
db.close();
