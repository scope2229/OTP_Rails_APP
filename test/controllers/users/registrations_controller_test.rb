require "test_helper"

class Users::RegistrationsControllerTest < ActionDispatch::IntegrationTest
  include InvisibleCaptcha

  setup do
    @user_params = {user:
                        {name: "Test User",
                         email: "user@test.com",
                         password: "TestPassword",
                         terms_of_service: "1"}}

    # With this feature enabled, we also need to submit an account
    if Jumpstart.config.register_with_account?
      @user_params[:user][:owned_accounts_attributes] = [{name: "Test Account"}]
    end
  end

  class BasicRegistrationTest < Users::RegistrationsControllerTest
    test "successfully registration form render" do
      get new_user_registration_path
      assert_response :success
      assert_includes response.body, "user[name]"
      assert_includes response.body, "user[email]"
      assert_includes response.body, "user[password]"
      assert_includes response.body, InvisibleCaptcha.sentence_for_humans
    end

    test "successful user registration" do
      assert_difference "User.count" do
        post user_registration_url, params: @user_params
      end
    end

    test "failed user registration" do
      assert_no_difference "User.count" do
        post user_registration_url, params: {}
      end
    end
  end

  class InvibleCaptchaTest < Users::RegistrationsControllerTest
    test "honeypot is not filled and user creation succeeds" do
      assert_difference "User.count" do
        post user_registration_url, params: @user_params.merge(honeypotx: "")
      end
    end

    test "honeypot is filled and user creation fails" do
      assert_no_difference "User.count" do
        post user_registration_url, params: @user_params.merge(honeypotx: "spam")
      end
    end
  end

  class RegisterWithAccountTest < Users::RegistrationsControllerTest
    test "doesn't prompt for account details on sign up if disabled" do
      Jumpstart.config.stub(:register_with_account?, false) do
        get new_user_registration_path
        assert_no_match I18n.t("helpers.label.account.name"), response.body
      end
    end

    test "prompts for account details on sign up if enabled" do
      Jumpstart.config.stub(:register_with_account?, true) do
        get new_user_registration_path
        assert_select "label", text: I18n.t("helpers.label.account.name")
      end
    end
  end

  class EncryptionPasswordTest < Users::RegistrationsControllerTest
    setup do
      @encryption_params = @user_params.deep_dup
      @encryption_params[:user][:encryption_password] = "encrypt_pass_123"
      @encryption_params[:user][:encryption_password_confirmation] = "encrypt_pass_123"
    end

    test "creates user with encryption password and generates keys" do
      assert_difference ["User.count", "EncryptionKey.count"], 1 do
        post user_registration_path, params: @encryption_params
      end

      user = User.find_by(email: @encryption_params[:user][:email])
      assert_not_nil user
      assert user.personal_account.present?
      assert user.personal_account.personal_key.present?

      personal_key = user.personal_account.personal_key
      assert_not_nil personal_key.public_key_b64
      assert_not_nil personal_key.enc_private_key_b64
      assert_not_nil personal_key.enc_nonce_b64
      assert_not_nil personal_key.kdf_salt_b64
      assert_not_nil personal_key.kdf_params
      assert_equal 1, personal_key.version
    end

    test "encryption key has valid base64 encoded values" do
      post user_registration_path, params: @encryption_params

      user = User.find_by(email: @encryption_params[:user][:email])
      personal_key = user.personal_account.personal_key

      # Verify all fields are valid base64
      assert_nothing_raised do
        Base64.urlsafe_decode64(personal_key.public_key_b64)
        Base64.urlsafe_decode64(personal_key.enc_private_key_b64)
        Base64.urlsafe_decode64(personal_key.enc_nonce_b64)
        Base64.urlsafe_decode64(personal_key.kdf_salt_b64)
      end
    end

    test "encryption key has correct KDF parameters" do
      post user_registration_path, params: @encryption_params

      user = User.find_by(email: @encryption_params[:user][:email])
      personal_key = user.personal_account.personal_key

      assert_equal RbNaCl::PasswordHash::Argon2::OPSLIMIT_INTERACTIVE, personal_key.kdf_params["opslimit"]
      assert_equal RbNaCl::PasswordHash::Argon2::MEMLIMIT_INTERACTIVE, personal_key.kdf_params["memlimit"]
      assert_equal RbNaCl::PasswordHash::Argon2::ALG_ARGON2ID13, personal_key.kdf_params["alg"]
    end

    test "different users get different encryption keys with same password" do
      post user_registration_path, params: @encryption_params
      delete destroy_user_session_path

      user1_params = @encryption_params.deep_dup
      user1_params[:user][:email] = "different@example.com"
      user1_params[:user][:name] = "Different User"
      post user_registration_path, params: user1_params

      user1 = User.find_by(email: @encryption_params[:user][:email])
      user2 = User.find_by(email: "different@example.com")

      key1 = user1.personal_account.personal_key
      key2 = user2.personal_account.personal_key

      # Keys should be different even with same password
      assert_not_equal key1.public_key_b64, key2.public_key_b64
      assert_not_equal key1.enc_private_key_b64, key2.enc_private_key_b64
      assert_not_equal key1.kdf_salt_b64, key2.kdf_salt_b64
    end

    test "creates user without encryption password" do
      assert_difference "User.count", 1 do
        assert_no_difference "EncryptionKey.count" do
          post user_registration_path, params: @user_params
        end
      end

      user = User.find_by(email: @user_params[:user][:email])
      assert_not_nil user
      assert user.personal_account.present?
      assert_nil user.personal_account.personal_key
    end
  end
end
