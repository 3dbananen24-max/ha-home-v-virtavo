# Home V / Virtavo — Intégration Home Assistant

[![hacs_badge](https://img.shields.io/badge/HACS-Custom-orange.svg)](https://github.com/hacs/integration)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Intégrez les caméras Wi-Fi sur batterie Virtavo / Home V (ipc365) dans Home Assistant, avec un flux vidéo qui survit à la mise en veille de la caméra, la détection de mouvement, et l'état de la batterie et de la charge.

Ces caméras sont vendues sous plusieurs marques et utilisent toutes la plateforme cloud ipc365 avec le protocole binaire CCDDEEFF.

## Fonctionnalités

- **Flux vidéo en direct** — source de flux MPEG-TS compatible avec Frigate, go2rtc et le composant stream natif de Home Assistant
- **Flux au repos** — sortie continue d'images fixes quand la caméra est en veille, pour que Frigate ne perde jamais le flux
- **Détection de mouvement** — binary sensor déclenché par les alertes PIR / IA de la caméra (personne, voiture, animal)
- **Réveil de la caméra** — bouton pour réveiller la caméra à la demande
- **Réveil sur mouvement** — interrupteur pour activer/désactiver le réveil automatique sur mouvement
- **Délai de mouvement** — entité number pour régler la durée pendant laquelle la caméra reste réveillée après un mouvement (10 à 600 s)
- **Niveau de batterie** — capteur avec icône dynamique selon le niveau de charge
- **État de charge** — binary sensor pour la détection de charge USB
- **Caméra réveillée** — binary sensor indiquant si la caméra diffuse actuellement

## Prérequis

- Une caméra Virtavo / Home V / ipc365 avec un compte cloud
- Home Assistant 2024.1+
- `ffmpeg` installé dans votre environnement Home Assistant (inclus dans HAOS et les images Docker de HA)
- `pycryptodome` (installé automatiquement)

## Installation

### HACS (recommandé)

1. Ouvrez HACS dans Home Assistant
2. Cliquez sur le menu à trois points → **Dépôts personnalisés**
3. Ajoutez l'URL de ce dépôt avec la catégorie **Integration**
4. Cherchez "Home V / Virtavo" et installez
5. Redémarrez Home Assistant

### Manuelle

1. Copiez le dossier `custom_components/home_v/` dans votre dossier `config/custom_components/` de Home Assistant
2. Redémarrez Home Assistant

## Configuration

1. Allez dans **Paramètres → Appareils et services → Ajouter une intégration**
2. Cherchez **Home V / Virtavo**
3. Saisissez les identifiants de votre compte ipc365 (par exemple `#virtavo#user@example.com`)
4. Sélectionnez la caméra à ajouter
5. L'intégration crée toutes les entités automatiquement

### Jeton de session (optionnel)

Si vous voulez que l'intégration coexiste avec l'application mobile sans la déconnecter, fournissez le jeton de session de l'application. Sans lui, l'intégration crée sa propre session et l'application mobile peut être déconnectée.

## Entités

| Entité | Type | Description |
|---|---|---|
| Camera | `camera` | Vue en direct + source du flux |
| Motion | `binary_sensor` | Détection de mouvement / PIR / IA |
| Camera Awake | `binary_sensor` | Indique si la caméra diffuse activement |
| Charging | `binary_sensor` | État de la charge USB |
| Battery | `sensor` | Pourcentage de batterie (0–100 %) |
| Wake Camera | `button` | Réveille la caméra manuellement |
| Wake on Motion | `switch` | Active/désactive le réveil automatique sur mouvement |
| Motion Timeout | `number` | Durée pendant laquelle la caméra reste réveillée après un mouvement |

## Fonctionnement

L'intégration se connecte aux serveurs cloud ipc365 avec le protocole binaire CCDDEEFF, obtenu par rétro-ingénierie, en TCP/UDP. Les images vidéo (H264, chiffrées avec une variante maison de DES) sont reçues via un relais UDP, déchiffrées, puis muxées en MPEG-TS avec ffmpeg pour être consommées par le composant stream de Home Assistant ou par des outils externes comme Frigate.

Quand la caméra est en veille, un flux au repos (image fixe à 15 fps) est émis pour que les consommateurs en aval (Frigate, go2rtc) gardent une connexion valide et puissent afficher immédiatement la vidéo en direct au réveil de la caméra.

## Licence

[MIT](LICENSE)
