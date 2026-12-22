"""Draw a saved terminal output as a picture: render.py output.txt "command" out.png"""
import sys

from PIL import Image, ImageDraw, ImageFont

lines = open(sys.argv[1], encoding="utf-8").read().rstrip("\n").split("\n")
command = "$ " + sys.argv[2]
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono"
regular, bold = ImageFont.truetype(FONT + ".ttf", 24), ImageFont.truetype(FONT + "-Bold.ttf", 24)
height, char = 34, regular.getlength("M")
size = (int(max(len(t) for t in [command, *lines]) * char) + 104, (len(lines) + 2) * height + 84)
image = Image.new("RGB", size, (22, 27, 34))
draw = ImageDraw.Draw(image)
draw.text((52, 40), command, font=bold, fill=(126, 231, 135))
y = 40 + height * 1.6
for line in lines:
    s = line.strip()
    font, color = regular, (201, 209, 217)
    if line and not line.startswith(" "): font, color = bold, (240, 246, 252)
    elif s.startswith("HIGH") or "DOES NOT MATCH" in s: font, color = bold, (255, 123, 114)
    elif s.startswith("MEDIUM"): font, color = bold, (227, 179, 65)
    elif s.startswith("Nothing to report") or s.startswith("signature  intact"): color = (126, 231, 135)
    elif line.startswith(" " * 10) or s.startswith("INFO"): color = (139, 148, 158)
    draw.text((52, y), line, font=font, fill=color)
    y += height
image.save(sys.argv[3])
