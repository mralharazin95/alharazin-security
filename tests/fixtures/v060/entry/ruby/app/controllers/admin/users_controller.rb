class Admin::UsersController < Admin::BaseController
  def index; end

  def destroy
    User.find(params[:id]).destroy
  end
end
