class ProjectsController < ApplicationController
  before_action :authenticate_user!, except: [:index, :show]

  def index; end

  def show; end

  def create
    Project.create!(params.require(:project).permit(:name))
  end

  def destroy
    project = Project.find(params[:id])
    authorize project
    project.destroy
  end
end
