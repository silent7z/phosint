# phosint

OSINT CLI pour numéros de téléphone français.

## Fonctionnalités

- Identification de l'opérateur attributaire via la base officielle ARCEP MAJNUM
- Génération de Google dorks multi-catégories (réseaux sociaux, annuaires, pastes, code source, archives, filetypes, fuites)
- Rapports console, Markdown, HTML, JSON
- Validation E.164 et détection du type de ligne

## Installation

git clone https://github.com/silent7z/phosint.git
cd phosint
python -m venv .venv
source .venv/bin/activate
pip install -e .

## Mise à jour de la base ARCEP
python scripts/update_arcep.py

À relancer chaque mois pour suivre les mises à jour de l'ARCEP.

## Utilisation
phosint scan 0612345678
phosint scan +33612345678 --format md --output rapport.md
phosint scan 0612345678 --format html -o rapport.html
phosint scan 0612345678 --offline
phosint scan 0612345678 --format json
