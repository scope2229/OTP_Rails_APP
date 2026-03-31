require 'rbnacl'
require 'base64'

class TeamKeyGrantService
  # Encrypt team admin key for a specific user
  # Uses sealed box (anonymous encryption) to encrypt the team key with user's personal public key
  #
  # @param team_key [EncryptionKey] The team's admin key (already decrypted)
  # @param member_public_key_b64 [String] Member's personal public key (base64)
  # @param role [String] Member's role (owner, admin, viewer)
  # @return [Hash] Encrypted team key package
  def self.encrypt_for_user(team_key:, member_public_key_b64:, role:)
    new(team_key, member_public_key_b64, role).encrypt_for_user
  end

  def initialize(team_key, member_public_key_b64, role)
    @team_key = team_key
    @member_public_key_b64 = member_public_key_b64
    @role = role
  end

  def encrypt_for_user
    # Prepare team key bundle to share
    team_key_bundle = {
      version: @team_key.version,
      publicKeyB64: @team_key.public_key_b64,
      encPrivateKeyB64: @team_key.enc_private_key_b64,
      encNonceB64: @team_key.enc_nonce_b64,
      kdfSaltB64: @team_key.kdf_salt_b64,
      kdfParams: @team_key.kdf_params
    }

    # Add post-quantum fields if v2
    if @team_key.version == 2
      team_key_bundle.merge!(
        pqPublicKeyB64: @team_key.pq_public_key_b64,
        pqEncPrivateKeyB64: @team_key.pq_enc_private_key_b64,
        pqEncNonceB64: @team_key.pq_enc_nonce_b64
      )
    end

    # Serialize bundle
    bundle_json = team_key_bundle.to_json

    # Encrypt with member's public key using sealed box
    member_public_key = decode_base64(@member_public_key_b64)
    encrypted = RbNaCl::Boxes::Sealed.from_public_key(member_public_key).encrypt(bundle_json)

    # For sealed box, we need to generate a nonce for consistency with client expectations
    # Note: Sealed box doesn't use a nonce, but we include one for API compatibility
    nonce = RbNaCl::Random.random_bytes(RbNaCl::SecretBox.nonce_bytes)

    {
      encrypted_team_key_b64: encode_base64(encrypted),
      nonce_b64: encode_base64(nonce),
      role: @role
    }
  end

  private

  def encode_base64(data)
    Base64.urlsafe_encode64(data, padding: false)
  end

  def decode_base64(data)
    Base64.urlsafe_decode64(data)
  end
end
