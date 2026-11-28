"""Start PhishGraph:  python run.py"""
import config
from app.main import create_app

if __name__ == "__main__":
    print(f"PhishGraph running at http://{config.HOST}:{config.PORT}  (press Ctrl+C to stop)")
    create_app().run(host=config.HOST, port=config.PORT, debug=False)
