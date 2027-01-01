import os
import argparse
import atexit
import csv
import sys
import json
import math
import queue
import re
import signal
import socket
import struct
import hashlib
import html
import ipaddress
import platform
import threading
import urllib.error
import urllib.request
import webbrowser
from io import StringIO
from datetime import datetime
from pathlib import Path
from typing import List, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import tkinter as tk
    from tkinter import ttk, scrolledtext, filedialog, messagebox, font as tkfont
except ImportError:
    tk = None
    ttk = None
    scrolledtext = None
    filedialog = None
    messagebox = None
    tkfont = None

try:
    import requests as _req
    HAVE_REQ = True
except ImportError:
    HAVE_REQ = False
