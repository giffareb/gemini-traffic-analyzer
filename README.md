# Windows Traffic Monitor with Gemini AI

A local network traffic monitor that uses Google Gemini AI to analyze outbound connections for suspicious activity.

## Features
- **Real-time Monitoring**: Tracks outbound connections, PIDs, and destination info.
- **GeoIP Integration**: Shows the country of destination IPs.
- **Local Risk Scoring**: Heuristic-based scoring (uncommon ports, high-risk countries).
- **AI Analysis**: Uses Google Gemini API to analyze traffic snapshots.
- **Privacy Focused**: API Key is not saved to disk. Traffic data is only sent to AI when you click "Analyze".

## Prerequisites
- Python 3.8 or later
- A Google Gemini API Key (Get one from [Google AI Studio](https://aistudio.google.com/))

## Installation

1.  Clone or download this repository.
2.  Install dependencies:
    ```bash
    pip install -r requirements.txt
    ```

## Usage

1.  Run the application:
    ```bash
    python main.py
    ```
2.  Enter your **Gemini API Key** in the top field.
3.  Click **Start Monitoring**.
4.  Wait for connections to appear.
5.  Click **Analyze with AI** to get a detailed report on the current connections.

## Configuration

You can modify `config.json` to customize:
- `refresh_interval`: How often to scan (seconds).
- `high_risk_countries`: List of country codes to flag.
- `whitelist_processes`: Processes to ignore or score lower.
- `whitelist_domains`: Domains to trust.

## Building the EXE (Windows)

To package this tool into a single `.exe` file for easy distribution:

1.  Install PyInstaller:
    ```bash
    pip install pyinstaller
    ```

2.  Run the build command:
    ```bash
    pyinstaller --noconsole --onefile --name "GeminiTrafficMonitor" main.py
    ```
    *Note: Remove `--noconsole` if you want to see debug output in a terminal window.*

3.  The executable will be in the `dist` folder: `dist/GeminiTrafficMonitor.exe`.

## Troubleshooting

- **No connections showing?** Try running as Administrator. Some processes require elevated privileges to inspect.
- **Gemini Error?** Ensure your API Key is valid and has quota remaining.
