from django.urls import path
from . import views

urlpatterns = [
    path('', views.rc5_page, name='rc5_page'),
    path('api/', views.api_rc5, name='api_rc5'),
    path('api/file/', views.api_rc5_file, name='api_rc5_file'),
]
