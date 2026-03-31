require 'rbnacl'
require 'base64'

# Attempt to load OQS library for quantum-resistant cryptography
begin
  require 'oqs'
  OQS_AVAILABLE = true
rescue LoadError
  OQS_AVAILABLE = false
  Rails.logger.warn "OQS library not available - quantum-resistant key generation disabled"
end

class EncryptionKeyGenerator
  # Constants matching mobile app's crypto parameters
  OPSLIMIT = RbNaCl::PasswordHash::Argon2::OPSLIMIT_INTERACTIVE
  MEMLIMIT = RbNaCl::PasswordHash::Argon2::MEMLIMIT_INTERACTIVE
  ALG = RbNaCl::PasswordHash::Argon2::ALG_ARGON2ID13
  VERSION_CLASSICAL = 1
  VERSION_HYBRID = 2

  def self.generate(password, version: VERSION_CLASSICAL)
    new(password, version: version).generate
  end

  def self.quantum_resistant_available?
    OQS_AVAILABLE
  end

  def initialize(password, version: VERSION_CLASSICAL)
    @password = password
    @version = version

    if @version == VERSION_HYBRID && !self.class.quantum_resistant_available?
      Rails.logger.warn "Quantum-resistant keys requested but OQS unavailable - falling back to v1"
      @version = VERSION_CLASSICAL
    end
  end

  def generate
    if @version == VERSION_HYBRID
      generate_hybrid
    else
      generate_classical
    end
  end

  private

  # Generate classical Curve25519 key bundle (v1)
  def generate_classical
    # Generate a new key pair
    private_key = RbNaCl::PrivateKey.generate
    public_key = private_key.public_key

    # Generate salt for KDF
    kdf_salt = RbNaCl::Random.random_bytes(RbNaCl::PasswordHash::Argon2::SALTBYTES)

    # Derive encryption key from password using Argon2
    derived_key = RbNaCl::PasswordHash.argon2(
      @password,
      kdf_salt,
      OPSLIMIT,
      MEMLIMIT,
      RbNaCl::SecretBox.key_bytes
    )

    # Generate nonce for encryption
    nonce = RbNaCl::Random.random_bytes(RbNaCl::SecretBox.nonce_bytes)

    # Encrypt the private key with the derived key
    secret_box = RbNaCl::SecretBox.new(derived_key)
    encrypted_private_key = secret_box.encrypt(nonce, private_key.to_bytes)

    {
      public_key_b64: Base64.urlsafe_encode64(public_key.to_bytes),
      enc_private_key_b64: Base64.urlsafe_encode64(encrypted_private_key),
      enc_nonce_b64: Base64.urlsafe_encode64(nonce),
      kdf_salt_b64: Base64.urlsafe_encode64(kdf_salt),
      kdf_params: {
        opslimit: OPSLIMIT,
        memlimit: MEMLIMIT,
        alg: ALG
      },
      version: VERSION_CLASSICAL
    }
  end

  # Generate hybrid quantum-resistant key bundle (v2)
  # Combines Curve25519 (classical) + Kyber-1024 (post-quantum)
  def generate_hybrid
    raise "OQS library not available" unless self.class.quantum_resistant_available?

    # 1. Generate classical Curve25519 keypair
    classical_private_key = RbNaCl::PrivateKey.generate
    classical_public_key = classical_private_key.public_key

    # 2. Generate post-quantum Kyber-1024 keypair
    oqs_kem = OQS::KEM.new('Kyber1024')
    pq_public_key = oqs_kem.generate_keypair
    pq_private_key = oqs_kem.export_secret_key

    # 3. Generate salt for KDF
    kdf_salt = RbNaCl::Random.random_bytes(RbNaCl::PasswordHash::Argon2::SALTBYTES)

    # 4. Derive KEK from password
    kek = RbNaCl::PasswordHash.argon2(
      @password,
      kdf_salt,
      OPSLIMIT,
      MEMLIMIT,
      RbNaCl::SecretBox.key_bytes
    )

    # 5. Encrypt classical private key with KEK
    classical_nonce = RbNaCl::Random.random_bytes(RbNaCl::SecretBox.nonce_bytes)
    classical_box = RbNaCl::SecretBox.new(kek)
    enc_classical_private = classical_box.encrypt(classical_nonce, classical_private_key.to_bytes)

    # 6. Encrypt post-quantum private key with KEK
    pq_nonce = RbNaCl::Random.random_bytes(RbNaCl::SecretBox.nonce_bytes)
    pq_box = RbNaCl::SecretBox.new(kek)
    enc_pq_private = pq_box.encrypt(pq_nonce, pq_private_key)

    {
      # Classical keypair
      public_key_b64: Base64.urlsafe_encode64(classical_public_key.to_bytes),
      enc_private_key_b64: Base64.urlsafe_encode64(enc_classical_private),
      enc_nonce_b64: Base64.urlsafe_encode64(classical_nonce),

      # Post-quantum keypair
      pq_public_key_b64: Base64.urlsafe_encode64(pq_public_key),
      pq_enc_private_key_b64: Base64.urlsafe_encode64(enc_pq_private),
      pq_enc_nonce_b64: Base64.urlsafe_encode64(pq_nonce),

      # KDF parameters
      kdf_salt_b64: Base64.urlsafe_encode64(kdf_salt),
      kdf_params: {
        opslimit: OPSLIMIT,
        memlimit: MEMLIMIT,
        alg: ALG
      },

      version: VERSION_HYBRID
    }
  end
end
