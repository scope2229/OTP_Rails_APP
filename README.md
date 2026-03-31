# AuthOtp Server

A Rails API backend for a secure OTP (One-Time Password) authenticator application. It provides encrypted cloud backup, synchronization, and team sharing of OTP tokens, with end-to-end encryption using Curve25519 and optional post-quantum hybrid cryptography (Kyber-1024).

Built from [Jumpstart Pro Rails](https://jumpstartrails.com), which provides the foundation for authentication, multitenancy, billing (via the Pay gem), and account management.

## How It Works

### Architecture

AuthOtp Server is the backend for a React Native mobile app. All OTP secrets are encrypted client-side before being sent to the server -- the server never sees plaintext OTP secrets.

### Key Concepts

- **Personal Accounts** -- Free tier. OTP tokens are stored locally on the device only. No cloud sync.
- **Team Accounts** -- Paid tier (Stripe subscription). Enables encrypted cloud backup, cross-device sync, and team OTP sharing.
- **Encryption Keys** -- Each account has a key pair (Curve25519). Private keys are encrypted with a password-derived key (Argon2id) before storage. Optional hybrid mode adds Kyber-1024 for post-quantum resistance.
- **OTP Sync** -- Bidirectional sync between client and server with conflict resolution based on timestamps and version numbers.
- **Team Key Shares** -- Team admin keys can be granted to members with role-based access (owner/admin/viewer). Members receive an encrypted copy of the team key, wrapped with their personal public key.
- **Recovery Bundles** -- Encrypted backups of team admin keys for disaster recovery.

### API Endpoints

All API endpoints are under `/api/v1` and use token-based authentication (`Authorization: token <token>`).

| Endpoint | Description |
|---|---|
| `POST /api/v1/auth` | Sign in, returns user + accounts with subscription status |
| `POST /api/v1/users` | Register a new user with optional encryption key |
| `GET /api/v1/me` | Current user profile with account subscription info |
| `POST /api/v1/accounts/:id/otp_items/sync` | Bidirectional OTP item sync |
| `GET /api/v1/accounts/:id/otp_items` | List encrypted OTP items |
| `POST /api/v1/accounts/:id/admin_key` | Create team admin encryption key |
| `POST /api/v1/accounts/:id/team_otp/enable` | Enable team OTP sharing |
| `POST /api/v1/accounts/:id/team_otp/grant` | Grant team access to a member |

Endpoints for OTP sync, team OTP, and admin keys require an active paid subscription on a team account.

## Requirements

- Ruby 3.3.6
- Node.js v20+ (with Yarn)
- PostgreSQL 12+
- Redis (for Action Cable and background jobs)
- libsodium (for RbNaCl encryption)
- Libvips or ImageMagick (for image processing)
- [Stripe CLI](https://stripe.com/docs/stripe-cli) (for processing webhooks in development)

### Installing libsodium

```bash
# macOS
brew install libsodium

# Ubuntu/Debian
sudo apt-get install libsodium-dev

# Fedora
sudo dnf install libsodium-devel
```

## Setup

1. Clone the repository:

```bash
git clone <your-repo-url> authotp-server
cd authotp-server
```

2. Edit `config/database.yml` with your PostgreSQL credentials.

3. Run the setup script to install dependencies and prepare the database:

```bash
bin/setup
```

4. Seed the database with subscription plans:

```bash
bin/rails db:seed
```

5. Configure Stripe credentials:

```bash
bin/rails credentials:edit
```

Add your Stripe keys:

```yaml
stripe:
  public_key: pk_test_...
  private_key: sk_test_...
  signing_secret: whsec_...
```

6. Update the Stripe price IDs in `db/seeds.rb` with your actual price IDs, then re-run `bin/rails db:seed`.

## Running the Server

Start all processes (Rails server, CSS/JS bundling, background jobs):

```bash
bin/dev
```

The server runs on `http://localhost:3002` by default.

To forward Stripe webhooks in development, uncomment the `stripe` line in `Procfile.dev` or run separately:

```bash
stripe listen --forward-to localhost:3002/webhooks/stripe
```

## Running Tests

```bash
bin/rails test
```

## Environment Variables

| Variable | Description |
|---|---|
| `DATABASE_URL` | PostgreSQL connection string (production) |
| `REDIS_URL` | Redis connection string |
| `STRIPE_PUBLIC_KEY` | Stripe publishable key |
| `STRIPE_PRIVATE_KEY` | Stripe secret key |
| `STRIPE_SIGNING_SECRET` | Stripe webhook signing secret |
