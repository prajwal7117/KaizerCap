Paste the KaizerCap mech-spider logo here.

Files the app looks for, in order:

    assets/logo.png     window icon + About dialog
    assets/logo.ico     Windows taskbar / shortcut icon
    assets/logo.gif     Tk fallback when Pillow is unavailable

The art shown in the design discussion is the intended source: a green and
gunmetal mechanical spider with a horned skull cockpit, red VISOR eyes, a red
jagged crest on the back plate, and the wordmark "KaizerCap" set in tall
blackletter-style capitals with "By Prajwal Yadav" beneath it.

Tk reads .ico and .png (via PhotoImage on Tk 8.6+, which handles PNG) without
Pillow. If you only have a JPG, convert it first:

    python -c "from PIL import Image; Image.open('logo.jpg').resize((256,256)).save('assets/logo.png')"

Nothing breaks when this folder is empty; the app falls back to a generated
vector-style icon drawn at runtime.
