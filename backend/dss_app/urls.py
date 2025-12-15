from django.urls import path
from . import views

urlpatterns = [
    path('', views.dss_page, name='dss_page'),
    path('api/generate_keys/', views.api_generate_keys, name='api_generate_keys'),
    path('api/sign/', views.api_sign_data, name='api_sign_data'),
    path('api/verify/', views.api_verify_data, name='api_verify_data'),
]