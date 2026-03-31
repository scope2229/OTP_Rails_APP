class RecoveryBundleService
  class << self
    # Create a recovery bundle for an admin key
    # Stores encrypted OTP data that can be recovered using the admin key
    #
    # @param admin_key [EncryptionKey] The admin encryption key
    # @param encrypted_data [Hash] Encrypted OTP package from client
    # @return [RecoveryBundle] The created recovery bundle
    def create_bundle(admin_key:, encrypted_data:)
      # Validate encrypted data structure
      unless encrypted_data.is_a?(Hash) && encrypted_data[:ciphertext_b64] && encrypted_data[:nonce_b64]
        raise ArgumentError, "encrypted_data must contain ciphertext_b64 and nonce_b64"
      end

      # Delete existing recovery bundle if present (one per admin key)
      admin_key.recovery_bundle&.destroy

      # Create new recovery bundle
      RecoveryBundle.create!(
        encryption_key: admin_key,
        encrypted_data_b64: encrypted_data[:ciphertext_b64],
        nonce_b64: encrypted_data[:nonce_b64],
        version: encrypted_data[:version] || 1
      )
    end

    # Retrieve recovery bundle for an admin key
    #
    # @param admin_key [EncryptionKey] The admin encryption key
    # @return [Hash] Bundle data for client decryption
    # @raise [ActiveRecord::RecordNotFound] If no recovery bundle exists
    def get_bundle(admin_key)
      bundle = admin_key.recovery_bundle

      unless bundle
        raise ActiveRecord::RecordNotFound, "No recovery bundle found for admin key #{admin_key.id}"
      end

      {
        encrypted_data_b64: bundle.encrypted_data_b64,
        nonce_b64: bundle.nonce_b64,
        version: bundle.version,
        admin_key: admin_key.to_bundle_hash,
        created_at: bundle.created_at.iso8601
      }
    end

    # Check if admin key has a recovery bundle
    #
    # @param admin_key [EncryptionKey] The admin encryption key
    # @return [Boolean] True if recovery bundle exists
    def exists?(admin_key)
      admin_key.recovery_bundle.present?
    end

    # Delete recovery bundle for an admin key
    #
    # @param admin_key [EncryptionKey] The admin encryption key
    # @return [Boolean] True if deleted, false if not found
    def delete_bundle(admin_key)
      bundle = admin_key.recovery_bundle
      return false unless bundle

      bundle.destroy
      true
    end
  end
end
