from django.urls import path
from . import views

urlpatterns = [
    path('', views.rsa_page, name='rsa_page'),

    path('api/generate_keys/', views.api_generate_keys, name='api_generate_keys'),

    path('api/encrypt/', views.api_encrypt_file, name='api_encrypt_file'),

    path('api/decrypt/', views.api_decrypt_file, name='api_decrypt_file'),
]