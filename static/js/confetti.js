// Confettis déclenchés uniquement quand le backend a posé data-confetti="on"
// sur <html> (c.-à-d. quand un Roi existe en base). Remplace l'ancien
// mécanisme basé sur le fichier includes/king.txt.
(function () {
    if (document.documentElement.getAttribute("data-confetti") !== "on") return;

    const canvas = document.getElementById("confetti");
    if (!canvas) return;

    const ctx = canvas.getContext("2d");
    let width, height;

    function resize() {
        width = canvas.width = window.innerWidth;
        height = canvas.height = window.innerHeight;
    }
    window.addEventListener("resize", resize);
    resize();

    const colors = ["#f94144", "#f8961e", "#f9c74f", "#90be6d", "#43aa8b", "#577590", "#ffd54a"];
    const COUNT = 150;
    const pieces = [];

    for (let i = 0; i < COUNT; i++) {
        pieces.push({
            x: Math.random() * width,
            y: Math.random() * height - height,
            r: 4 + Math.random() * 6,
            color: colors[(Math.random() * colors.length) | 0],
            speed: 1 + Math.random() * 3,
            angle: Math.random() * Math.PI * 2,
            spin: (Math.random() - 0.5) * 0.2,
            sway: 0.5 + Math.random(),
        });
    }

    function draw() {
        ctx.clearRect(0, 0, width, height);
        for (const p of pieces) {
            p.y += p.speed;
            p.x += Math.sin(p.angle) * p.sway;
            p.angle += p.spin;

            if (p.y > height + 10) {
                p.y = -10;
                p.x = Math.random() * width;
            }

            ctx.save();
            ctx.translate(p.x, p.y);
            ctx.rotate(p.angle);
            ctx.fillStyle = p.color;
            ctx.fillRect(-p.r / 2, -p.r / 2, p.r, p.r * 0.6);
            ctx.restore();
        }
        requestAnimationFrame(draw);
    }
    draw();
})();
