namespace :api, defaults: {format: :json} do
  namespace :v1 do
    resource :auth
    resource :me, controller: :me
    resource :password
    resources :accounts do
      resource :admin_key, only: [:create, :show, :destroy] do
        post :download, on: :collection
      end
      resources :otp_items, only: [:index, :show, :create, :update, :destroy] do
        post :sync, on: :collection
      end
      resource :team_otp, controller: :team_otp, only: [] do
        post :enable, on: :collection
        post :grant, on: :collection
        delete :revoke, on: :collection
        get :members, on: :collection
        get :items, on: :collection
      end
    end
    resources :users
    resources :notification_tokens, param: :token, only: [:create, :destroy]
  end
end

resources :api_tokens
