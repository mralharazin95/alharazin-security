class UsersController < ApplicationController
  def search
    @users = User.where("name = '#{params[:name]}'")
    render json: @users
  end

  def show
    @user = User.where(id: params[:id]).first
    render json: @user
  end
end
