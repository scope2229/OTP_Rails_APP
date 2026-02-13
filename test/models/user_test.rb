require "test_helper"

class UserTest < ActiveSupport::TestCase
  test "user has many accounts" do
    user = users(:one)
    assert_includes user.accounts, accounts(:one)
    assert_includes user.accounts, accounts(:company)
  end

  test "user has a personal account" do
    user = users(:one)
    assert_equal accounts(:one), user.personal_account
  end

  test "can delete user with accounts" do
    assert_difference "User.count", -1 do
      users(:one).destroy
    end
  end

  test "renders name with ActionText to_plain_text" do
    user = users(:one)
    assert_equal user.name, user.attachable_plain_text_representation
  end

  test "can search users by name generated column" do
    assert_equal users(:one), User.search("one").first
  end

  test "encryption_password virtual attribute can be set and read" do
    user = User.new
    user.encryption_password = "test_password"

    assert_equal "test_password", user.encryption_password
  end

  test "encryption_password_confirmation virtual attribute can be set and read" do
    user = User.new
    user.encryption_password_confirmation = "test_password"

    assert_equal "test_password", user.encryption_password_confirmation
  end

  test "validates encryption_password matches confirmation on create" do
    user = User.new(
      email: "test@example.com",
      password: "password123",
      first_name: "Test",
      last_name: "User",
      terms_of_service: true,
      encryption_password: "encrypt123",
      encryption_password_confirmation: "different123"
    )

    assert_not user.valid?
    assert_includes user.errors[:encryption_password_confirmation], "doesn't match Encryption Password"
  end

  test "allows creation when encryption_passwords match" do
    user = User.new(
      email: "test@example.com",
      password: "password123",
      first_name: "Test",
      last_name: "User",
      terms_of_service: true,
      encryption_password: "encrypt123",
      encryption_password_confirmation: "encrypt123"
    )

    # Should not have encryption password errors
    user.valid?
    assert_not_includes user.errors[:encryption_password_confirmation], "doesn't match Encryption Password"
  end

  test "does not validate encryption_password when not present" do
    user = User.new(
      email: "test@example.com",
      password: "password123",
      first_name: "Test",
      last_name: "User",
      terms_of_service: true
    )

    user.valid?
    # Should not have encryption password errors when not provided
    assert_empty user.errors[:encryption_password_confirmation]
  end

  test "does not validate encryption_password on update" do
    user = users(:one)

    user.encryption_password = "new_password"
    user.encryption_password_confirmation = "different_password"

    # Should be valid on update even with mismatched encryption passwords
    # because validation is only on :create
    assert user.valid?
  end
end
