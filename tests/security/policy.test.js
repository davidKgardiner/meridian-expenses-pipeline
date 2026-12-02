// 1. Load 'supertest' — this lets us send fake web requests (GET, POST) to our app without opening Chrome
const request = require('supertest');

// 2. Load 'path' — this helps us build safe file paths on Windows and Linux
const path = require('path');

// 3. Set a fake secret key BEFORE loading our app (because server_fix.js crashes if JWT_SECRET is missing)
process.env.JWT_SECRET = 'test-only-super-secret-jwt-key-minimum-32-chars!!';

// 4. Tell our app to use a separate test database so we don't mess up real data
process.env.APP_DB = path.join(__dirname, '..', '..', 'test_ci.db');

// 5. Load our Express app from server_fix.js
const app = require('../../server_fix');

// -------------------------------------------------------------------------
// TEST 1: Horizontal Access Control / IDOR (CWE-639)
// Goal: Make sure user "bob" CANNOT view user "alice"'s expense claim (#1)
// -------------------------------------------------------------------------
test('Test 1 (IDOR): Bob cannot view Alice expense claim #1', async () => {
  // Create a fake browser session that remembers login cookies
  const bobBrowser = request.agent(app);

  // Step A: Log in as Bob
  await bobBrowser
    .post('/login')
    .type('form')
    .send({ username: 'bob', password: 'BobPass123!' });

  // Step B: Try to open Alice's claim (/claim/1)
  const response = await bobBrowser.get('/claim/1');

  // Step C: Check that the server blocks Bob with HTTP 403 (Forbidden)
  expect(response.status).toBe(403);

  // Step D: Check that Alice's secret flight note is NOT hidden in the page text
  expect(response.text).not.toContain('CONFIDENTIAL_ALICE_FLIGHT_REF_991');
});

// -------------------------------------------------------------------------
// TEST 2: Vertical Privilege Escalation (CWE-862)
// Goal: Make sure normal staff ("alice") CANNOT open the admin users page
// -------------------------------------------------------------------------
test('Test 2 (Admin Access): Normal staff Alice cannot open /admin/users', async () => {
  // Create a fake browser session for Alice
  const aliceBrowser = request.agent(app);

  // Step A: Log in as Alice (who only has the 'staff' role)
  await aliceBrowser
    .post('/login')
    .type('form')
    .send({ username: 'alice', password: 'AlicePass123!' });

  // Step B: Try to visit the admin-only page
  const response = await aliceBrowser.get('/admin/users');

  // Step C: Check that the server blocks Alice with HTTP 403 (Forbidden)
  expect(response.status).toBe(403);
});

// -------------------------------------------------------------------------
// TEST 3: Business Logic Validation (CWE-840)
// Goal: Make sure nobody can submit a negative expense amount like -250.00
// -------------------------------------------------------------------------
test('Test 3 (Business Rule): Reject negative expense amounts', async () => {
  // Create a fake browser session for Alice
  const aliceBrowser = request.agent(app);

  // Step A: Log in as Alice
  await aliceBrowser
    .post('/login')
    .type('form')
    .send({ username: 'alice', password: 'AlicePass123!' });

  // Step B: Try to submit an expense claim with -250.00
  const response = await aliceBrowser
    .post('/claims')
    .type('form')
    .send({
      merchant: 'Fake Refund',
      amount: '-250.00',
      note: 'Testing negative amount'
    });

  // Step C: Check that the server rejects it with HTTP 400 (Bad Request)
  expect(response.status).toBe(400);
});

// -------------------------------------------------------------------------
// TEST 4: Open Redirect Protection (CWE-601)
// Goal: Make sure /go?next=https://evil.com does NOT send users off-site
// -------------------------------------------------------------------------
test('Test 4 (Open Redirect): Block external website redirects', async () => {
  // Send a GET request with an evil external website in the ?next= parameter
  const response = await request(app).get('/go?next=https://evil.example.com');

  // Check that the server ignores the evil link and safely redirects to '/'
  expect(response.headers.location).toBe('/');
});