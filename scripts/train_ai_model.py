import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from ticket_system import create_app
from ticket_system.ai_model import train_isolation_forest


def main():
    """Train the Day 3 Isolation Forest model from the example CSV dataset."""
    app = create_app()

    with app.app_context():
        model_bundle = train_isolation_forest(
            app.config["AI_TRAINING_DATA_PATH"],
            app.config["AI_MODEL_PATH"],
        )

        print("AI model trained successfully.")
        print(f"Model version: {model_bundle['version']}")
        print(f"Features: {', '.join(model_bundle['feature_names'])}")
        print(f"Saved to: {app.config['AI_MODEL_PATH']}")


if __name__ == "__main__":
    main()
