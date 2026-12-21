class ArticlesController < ApplicationController
  before_action :authenticate_user!, only: [:index, :create]

  def index
    @articles = Article.all
  end

  def create
    Article.create!(params.require(:article).permit(:title))
  end

  def destroy
    Article.find(params[:id]).destroy
  end
end
