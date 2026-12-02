"""Train the URL and Email NLP classifiers.

  python train_model.py                               # synthetic demo data (both models)
  python train_model.py --csv urls.csv                # real URL dataset: columns url,label (1=phishing, 0=legit)
  python train_model.py --email-csv emails.csv        # real Email dataset: columns text,label (1=phishing, 0=legit)
"""

import argparse
import csv

import ml_model


def _load_csv(path: str, text_col: str, label_col: str = "label"):
    items, labels = [], []
    seen = set()
    with open(path, newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.DictReader(fh):
            val = (row.get(text_col) or "").strip()
            lbl = row.get(label_col)
            if not val or lbl is None or val in seen:
                continue
            seen.add(val)
            items.append(val)
            labels.append(int(lbl))
    return items, labels


def main():
    ap = argparse.ArgumentParser(description="Train Phishing URL and Email ML classifiers.")
    ap.add_argument("--csv", "--url-csv", dest="url_csv", help="Labelled CSV with 'url' and 'label' columns")
    ap.add_argument("--email-csv", help="Labelled CSV with 'text' and 'label' columns")
    ap.add_argument("--skip-email", action="store_true", help="Only train URL classifier")
    args = ap.parse_args()

    if args.url_csv:
        urls, labels = _load_csv(args.url_csv, "url")
        print(f"Loaded {len(urls)} unique URLs from {args.url_csv}")
        ml_model.train(urls, labels, source=args.url_csv, verbose=True)
    else:
        print("No URL CSV given - training URL classifier on synthetic demo data.")
        ml_model.train(verbose=True)
    print(f"URL model saved to {ml_model.MODEL_PATH}\n")

    if not args.skip_email:
        if args.email_csv:
            texts, labels = _load_csv(args.email_csv, "text")
            print(f"Loaded {len(texts)} unique emails from {args.email_csv}")
            ml_model.train_email_model(texts, labels, source=args.email_csv, verbose=True)
        else:
            print("No Email CSV given - training Email NLP classifier on synthetic demo data.")
            ml_model.train_email_model(verbose=True)
        print(f"Email model saved to {ml_model.EMAIL_MODEL_PATH}")


if __name__ == "__main__":
    main()
