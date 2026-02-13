class User < ApplicationRecord
  has_prefix_id :user

  include Accounts
  include Agreements
  include Authenticatable
  include Mentions
  include Notifiable
  include Searchable
  include Theme

  attr_accessor :encryption_password, :encryption_password_confirmation

  has_one_attached :avatar
  has_person_name

  validates :avatar, resizable_image: true
  # validates :name, presence: true
  validate :encryption_password_match, on: :create, if: -> { encryption_password.present? }

  private

  def encryption_password_match
    if encryption_password != encryption_password_confirmation
      errors.add(:encryption_password_confirmation, "doesn't match Encryption Password")
    end
  end
end
