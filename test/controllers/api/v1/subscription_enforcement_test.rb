require "test_helper"

class SubscriptionEnforcementTest < ActionDispatch::IntegrationTest
  setup do
    @user_one = users(:one)
    @personal_account = accounts(:one) # personal: true
    @team_account = accounts(:team_account) # personal: false, no subscription
    @token = api_tokens(:one).token # belongs to user :one
    @headers = {Authorization: "token #{@token}"}
  end

  # --- Personal account → 403 on gated endpoints ---

  test "personal account gets 403 on otp_items sync" do
    post sync_api_v1_account_otp_items_url(account_id: @personal_account.id),
      params: {items: [], deleted_ids: [], last_sync_at: nil},
      headers: @headers,
      as: :json

    assert_response :forbidden
    assert_equal "personal_account_not_eligible", response.parsed_body["code"]
  end

  test "personal account gets 403 on otp_items index" do
    get api_v1_account_otp_items_url(account_id: @personal_account.id),
      headers: @headers,
      as: :json

    assert_response :forbidden
    assert_equal "personal_account_not_eligible", response.parsed_body["code"]
  end

  test "personal account gets 403 on team_otp enable" do
    post enable_api_v1_account_team_otp_url(account_id: @personal_account.id),
      headers: @headers,
      as: :json

    assert_response :forbidden
    assert_equal "personal_account_not_eligible", response.parsed_body["code"]
  end

  test "personal account gets 403 on admin_key create" do
    post api_v1_account_admin_key_url(account_id: @personal_account.id),
      headers: @headers,
      as: :json

    assert_response :forbidden
    assert_equal "personal_account_not_eligible", response.parsed_body["code"]
  end

  # --- Unsubscribed team account → 402 on gated endpoints ---

  test "unsubscribed team account gets 402 on otp_items sync" do
    post sync_api_v1_account_otp_items_url(account_id: @team_account.id),
      params: {items: [], deleted_ids: [], last_sync_at: nil},
      headers: @headers,
      as: :json

    assert_response :payment_required
    assert_equal "subscription_required", response.parsed_body["code"]
  end

  test "unsubscribed team account gets 402 on otp_items index" do
    get api_v1_account_otp_items_url(account_id: @team_account.id),
      headers: @headers,
      as: :json

    assert_response :payment_required
    assert_equal "subscription_required", response.parsed_body["code"]
  end

  test "unsubscribed team account gets 402 on team_otp enable" do
    post enable_api_v1_account_team_otp_url(account_id: @team_account.id),
      headers: @headers,
      as: :json

    assert_response :payment_required
    assert_equal "subscription_required", response.parsed_body["code"]
  end

  test "unsubscribed team account gets 402 on admin_key create" do
    post api_v1_account_admin_key_url(account_id: @team_account.id),
      headers: @headers,
      as: :json

    assert_response :payment_required
    assert_equal "subscription_required", response.parsed_body["code"]
  end

  # --- Me endpoint exposes subscription status ---

  test "me endpoint returns not_eligible for personal account" do
    get api_v1_me_url, headers: @headers, as: :json

    assert_response :success
    accounts = response.parsed_body["accounts"]
    personal = accounts.find { |a| a["id"] == @personal_account.id }

    assert_not_nil personal
    assert_equal "not_eligible", personal["subscription"]["status"]
    assert_nil personal["subscription"]["plan"]
  end

  test "me endpoint returns inactive for unsubscribed team account" do
    get api_v1_me_url, headers: @headers, as: :json

    assert_response :success
    accounts = response.parsed_body["accounts"]
    team = accounts.find { |a| a["id"] == @team_account.id }

    assert_not_nil team
    assert_equal "inactive", team["subscription"]["status"]
  end
end
