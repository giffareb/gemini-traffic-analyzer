import json
import os
import fnmatch

CONFIG_FILE = 'config.json'

DEFAULT_CONFIG = {
    "refresh_interval": 5,
    "high_risk_countries": ["RU", "CN", "KP"],
    "whitelist_processes": ["chrome.exe", "firefox.exe"],
    "whitelist_domains": ["*.google.com"],
    "max_history": 100
}

def load_config():
    if not os.path.exists(CONFIG_FILE):
        save_config(DEFAULT_CONFIG)
        return DEFAULT_CONFIG
    
    try:
        with open(CONFIG_FILE, 'r') as f:
            return json.load(f)
    except Exception as e:
        print(f"Error loading config: {e}")
        return DEFAULT_CONFIG

def save_config(config):
    try:
        with open(CONFIG_FILE, 'w') as f:
            json.dump(config, f, indent=4)
    except Exception as e:
        print(f"Error saving config: {e}")

def is_whitelisted_process(process_name, config):
    if not process_name:
        return False
    return process_name.lower() in [p.lower() for p in config.get('whitelist_processes', [])]

def is_whitelisted_domain(domain, config):
    if not domain:
        return False
    for pattern in config.get('whitelist_domains', []):
        if fnmatch.fnmatch(domain, pattern):
            return True
    return False
