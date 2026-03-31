require "test_helper"

class TeamKeyShareTest < ActiveSupport::TestCase
  def setup
    @account = accounts(:team_account)
    @user = users(:one)
    @admin_key = encryption_keys(:team_admin_key)

    @valid_share = {
      encrypted_team_key_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(64), padding: false),
      nonce_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(24), padding: false),
      role: 'viewer'
    }
  end

  test "valid team key share" do
    share = @account.team_key_shares.build(@valid_share.merge(
      user: @user,
      encryption_key: @admin_key
    ))
    assert share.valid?, share.errors.full_messages.join(", ")
  end

  test "requires encrypted team key" do
    share = @account.team_key_shares.build(@valid_share.except(:encrypted_team_key_b64).merge(
      user: @user,
      encryption_key: @admin_key
    ))
    refute share.valid?
    assert_includes share.errors[:encrypted_team_key_b64], "can't be blank"
  end

  test "requires nonce" do
    share = @account.team_key_shares.build(@valid_share.except(:nonce_b64).merge(
      user: @user,
      encryption_key: @admin_key
    ))
    refute share.valid?
    assert_includes share.errors[:nonce_b64], "can't be blank"
  end

  test "validates role inclusion" do
    share = @account.team_key_shares.build(@valid_share.merge(
      role: 'superadmin',
      user: @user,
      encryption_key: @admin_key
    ))
    refute share.valid?
    assert_includes share.errors[:role], "is not included in the list"
  end

  test "only one owner per account" do
    # Create first owner
    @account.team_key_shares.create!(@valid_share.merge(
      role: 'owner',
      user: @user,
      encryption_key: @admin_key
    ))

    # Try to create second owner
    user2 = users(:two)
    share2 = @account.team_key_shares.build(@valid_share.merge(
      role: 'owner',
      user: user2,
      encryption_key: @admin_key
    ))

    refute share2.valid?
    assert_includes share2.errors[:role], "only one owner allowed per account"
  end

  test "role checking methods" do
    owner_share = @account.team_key_shares.build(@valid_share.merge(role: 'owner'))
    admin_share = @account.team_key_shares.build(@valid_share.merge(role: 'admin'))
    viewer_share = @account.team_key_shares.build(@valid_share.merge(role: 'viewer'))

    assert owner_share.owner?
    refute owner_share.admin?
    refute owner_share.viewer?

    refute admin_share.owner?
    assert admin_share.admin?
    refute admin_share.viewer?

    refute viewer_share.owner?
    refute viewer_share.admin?
    assert viewer_share.viewer?
  end

  test "can_manage_team returns true for owner and admin" do
    owner_share = @account.team_key_shares.build(@valid_share.merge(role: 'owner'))
    admin_share = @account.team_key_shares.build(@valid_share.merge(role: 'admin'))
    viewer_share = @account.team_key_shares.build(@valid_share.merge(role: 'viewer'))

    assert owner_share.can_manage_team?
    assert admin_share.can_manage_team?
    refute viewer_share.can_manage_team?
  end

  test "revoke marks share as revoked" do
    share = @account.team_key_shares.create!(@valid_share.merge(
      user: @user,
      encryption_key: @admin_key
    ))

    assert share.active?
    refute share.revoked?

    share.revoke!

    refute share.active?
    assert share.revoked?
    assert share.revoked_at.present?
  end

  test "restore marks share as active" do
    share = @account.team_key_shares.create!(@valid_share.merge(
      user: @user,
      encryption_key: @admin_key,
      revoked_at: 1.day.ago
    ))

    refute share.active?
    assert share.revoked?

    share.restore!

    assert share.active?
    refute share.revoked?
    assert_nil share.revoked_at
  end

  test "active scope returns only active shares" do
    active_share = @account.team_key_shares.create!(@valid_share.merge(
      user: @user,
      encryption_key: @admin_key
    ))

    revoked_share = @account.team_key_shares.create!(@valid_share.merge(
      user: users(:two),
      encryption_key: @admin_key,
      revoked_at: 1.day.ago
    ))

    active_shares = TeamKeyShare.active
    assert_includes active_shares, active_share
    refute_includes active_shares, revoked_share
  end

  test "to_share_hash returns correct structure" do
    share = @account.team_key_shares.create!(@valid_share.merge(
      user: @user,
      encryption_key: @admin_key,
      role: 'admin'
    ))

    hash = share.to_share_hash

    assert_equal share.id, hash[:id]
    assert_equal @user.id, hash[:user_id]
    assert_equal @user.email, hash[:user_email]
    assert_equal @user.name, hash[:user_name]
    assert_equal 'admin', hash[:role]
    assert_equal @valid_share[:encrypted_team_key_b64], hash[:encrypted_team_key_b64]
    assert_equal @valid_share[:nonce_b64], hash[:nonce_b64]
    assert hash[:active]
  end

  test "touch_last_accessed updates timestamp" do
    share = @account.team_key_shares.create!(@valid_share.merge(
      user: @user,
      encryption_key: @admin_key
    ))

    assert_nil share.last_accessed_at

    share.touch_last_accessed!
    share.reload

    assert share.last_accessed_at.present?
  end
end
