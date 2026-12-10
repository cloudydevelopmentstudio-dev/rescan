"""ASGI entry point: uvicorn rescan.server:app"""
from .api import app_from_env

app = app_from_env()
