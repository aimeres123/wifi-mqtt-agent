from pathlib import Path
import tempfile
import unittest

import pandas as pd

from wifi_mqtt_agent.simulation import generate_dataset
from wifi_mqtt_agent.detection import train_model
from wifi_mqtt_agent.evaluation import evaluate


class PipelineSmokeTest(unittest.TestCase):
    def test_dataset_and_training_pipeline(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            dataset = root / "events.csv"
            model = root / "model.joblib"
            output = root / "results"

            frame = generate_dataset(dataset, seed=42)
            self.assertEqual(len(frame), 720)
            self.assertEqual(int((frame["split"] == "train").sum()), 320)
            self.assertEqual(int((frame["split"] == "validation").sum()), 160)
            self.assertEqual(int((frame["split"] == "test").sum()), 240)

            train_model(dataset, model)
            metrics = evaluate(dataset, model, output)
            self.assertEqual(len(metrics), 3)
            self.assertTrue((output / "alerts.csv").exists())
            self.assertTrue((output / "comparacion_detectores.png").exists())
            self.assertTrue((output / "performance.json").exists())


if __name__ == "__main__":
    unittest.main()
