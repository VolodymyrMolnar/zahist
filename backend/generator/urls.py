from django.urls import path
from . import views

urlpatterns = [
    path('', views.generator_page, name='generator_page'),
    path('generate/', views.api_generate, name='api_generate'),
    path('download/<str:filename>/', views.download_generated, name='download_generated'),

]