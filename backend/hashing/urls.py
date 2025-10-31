from django.urls import path
from . import views

urlpatterns = [
    path('md5/text/', views.api_md5_text, name='api_md5_text'),
    path('md5/file/', views.api_md5_file, name='api_md5_file'),
    path('md5/verify/', views.api_verify_md5, name='api_verify_md5'),
    path('download_md5/<str:filename>/', views.download_md5, name='download_md5'),
]
