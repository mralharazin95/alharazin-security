Rails.application.routes.draw do
  resources :articles, only: [:index, :create, :destroy]
  resources :projects, only: %i[index show create destroy]
  namespace :admin do
    resources :users, only: [:index, :destroy]
  end
  resource :session, only: [:new, :create]
  get "up" => "rails/health#show"
  # resources :secrets
end
