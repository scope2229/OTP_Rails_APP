require "test_helper"

class UserRegistrationWithEncryptionTest < ActionDispatch::IntegrationTest
  test "complete user registration flow with encryption password" do
    # Submit registration form
    assert_difference ["User.count", "Account.count", "EncryptionKey.count"], 1 do
      post user_registration_path, params: {
        user: {
          email: "testuser@example.com",
          password: "password123456",
          name: "Test User",
          first_name: "Test",
          last_name: "User",
          encryption_password: "my_secure_encryption_pass",
          encryption_password_confirmation: "my_secure_encryption_pass",
          terms_of_service: "1"
        }
      }
    end

    # Follow redirect
    follow_redirect!

    # User should be created
    user = User.find_by(email: "testuser@example.com")
    assert_not_nil user

    # Personal account should be created
    assert user.personal_account.present?
    assert user.personal_account.personal?

    # Encryption key should be created
    encryption_key = user.personal_account.personal_key
    assert_not_nil encryption_key

    # Verify encryption key structure
    assert_not_nil encryption_key.public_key_b64
    assert_not_nil encryption_key.enc_private_key_b64
    assert_not_nil encryption_key.enc_nonce_b64
    assert_not_nil encryption_key.kdf_salt_b64
    assert encryption_key.kdf_params.is_a?(Hash)
    assert_equal 1, encryption_key.version

    # Verify we can decrypt the private key with the password
    kdf_salt = Base64.urlsafe_decode64(encryption_key.kdf_salt_b64)
    derived_key = RbNaCl::PasswordHash.argon2(
      "my_secure_encryption_pass",
      kdf_salt,
      encryption_key.kdf_params["opslimit"],
      encryption_key.kdf_params["memlimit"],
      RbNaCl::SecretBox.key_bytes
    )

    nonce = Base64.urlsafe_decode64(encryption_key.enc_nonce_b64)
    encrypted_private_key = Base64.urlsafe_decode64(encryption_key.enc_private_key_b64)
    secret_box = RbNaCl::SecretBox.new(derived_key)

    assert_nothing_raised do
      decrypted_private_key = secret_box.decrypt(nonce, encrypted_private_key)
      assert_equal RbNaCl::PrivateKey::BYTES, decrypted_private_key.bytesize
    end
  end

  test "user registration without encryption password works" do
    assert_difference "User.count", 1 do
      assert_difference "Account.count", 1 do
        assert_no_difference "EncryptionKey.count" do
          post user_registration_path, params: {
            user: {
              email: "user_no_encrypt@example.com",
              password: "password123456",
              name: "No Encrypt User",
              first_name: "No Encrypt",
              last_name: "User",
              terms_of_service: "1"
            }
          }
        end
      end
    end

    user = User.find_by(email: "user_no_encrypt@example.com")
    assert_not_nil user
    assert user.personal_account.present?
    assert_nil user.personal_account.personal_key
  end

  test "registration fails with mismatched encryption passwords" do
    assert_no_difference ["User.count", "EncryptionKey.count"] do
      post user_registration_path, params: {
        user: {
          email: "mismatch@example.com",
          password: "password123456",
          name: "Mismatch User",
          first_name: "Mismatch",
          last_name: "User",
          encryption_password: "password1",
          encryption_password_confirmation: "password2",
          terms_of_service: "1"
        }
      }
    end

    assert_response :unprocessable_entity # Stays on form with validation errors
    # User should not be created
    assert_nil User.find_by(email: "mismatch@example.com")
  end

  test "encryption key is unique per user" do
    # Create first user
    post user_registration_path, params: {
      user: {
        email: "user1@example.com",
        password: "password123",
        name: "User One",
        first_name: "User",
        last_name: "One",
        encryption_password: "same_password",
        encryption_password_confirmation: "same_password",
        terms_of_service: "1"
      }
    }

    # Sign out first user before registering second
    delete destroy_user_session_path

    # Create second user with same encryption password
    post user_registration_path, params: {
      user: {
        email: "user2@example.com",
        password: "password123",
        name: "User Two",
        first_name: "User",
        last_name: "Two",
        encryption_password: "same_password",
        encryption_password_confirmation: "same_password",
        terms_of_service: "1"
      }
    }

    user1 = User.find_by(email: "user1@example.com")
    user2 = User.find_by(email: "user2@example.com")

    key1 = user1.personal_account.personal_key
    key2 = user2.personal_account.personal_key

    # Keys should be different even though password is the same
    assert_not_equal key1.public_key_b64, key2.public_key_b64
    assert_not_equal key1.enc_private_key_b64, key2.enc_private_key_b64
  end
end
