class TeamKeyShare < ApplicationRecord
  belongs_to :account
  belongs_to :user
  belongs_to :encryption_key

  BASE64_RE = /\A[A-Za-z0-9_\-]+={0,2}\z/

  ROLES = %w[owner admin viewer].freeze

  validates :encrypted_team_key_b64, presence: true, format: { with: BASE64_RE }
  validates :nonce_b64, presence: true, format: { with: BASE64_RE }
  validates :role, presence: true, inclusion: { in: ROLES }
  validates :user_id, uniqueness: {
    scope: [:account_id, :revoked_at],
    message: "already has an active team key share for this account"
  }

  validate :user_must_be_team_member
  validate :only_one_owner_per_account

  # Scopes
  scope :active, -> { where(revoked_at: nil) }
  scope :revoked, -> { where.not(revoked_at: nil) }
  scope :by_role, ->(role) { where(role: role) }
  scope :owners, -> { where(role: 'owner') }
  scope :admins, -> { where(role: 'admin') }
  scope :viewers, -> { where(role: 'viewer') }

  # Role checking methods
  def owner?
    role == 'owner'
  end

  def admin?
    role == 'admin'
  end

  def viewer?
    role == 'viewer'
  end

  def can_manage_team?
    owner? || admin?
  end

  def can_grant_access?
    owner? || admin?
  end

  def can_revoke_access?
    owner?
  end

  # Access management
  def revoke!
    update!(revoked_at: Time.current)
  end

  def restore!
    update!(revoked_at: nil)
  end

  def active?
    revoked_at.nil?
  end

  def revoked?
    revoked_at.present?
  end

  def touch_last_accessed!
    update_column(:last_accessed_at, Time.current)
  end

  # Convert to JSON for API response
  def to_share_hash
    {
      id: id,
      user_id: user_id,
      user_email: user.email,
      user_name: user.name,
      role: role,
      encrypted_team_key_b64: encrypted_team_key_b64,
      nonce_b64: nonce_b64,
      active: active?,
      created_at: created_at.iso8601,
      last_accessed_at: last_accessed_at&.iso8601
    }
  end

  private

  def user_must_be_team_member
    return if account.nil? || user.nil?

    unless account.users.include?(user)
      errors.add(:user, "must be a member of the team account")
    end
  end

  def only_one_owner_per_account
    return unless role == 'owner' && account.present?

    existing_owner = TeamKeyShare.active
                                  .where(account: account, role: 'owner')
                                  .where.not(id: id)
                                  .exists?

    if existing_owner
      errors.add(:role, "only one owner allowed per account")
    end
  end
end
