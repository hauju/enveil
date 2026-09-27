(() => {
    window.__enveilHeroCleanup?.();
    const canvas = document.getElementById('vault-particles');
    const hero = canvas?.closest('.vault-hero');
    const ctx = canvas?.getContext('2d');
    if (!ctx || !hero) return;

    const reduced = matchMedia('(prefers-reduced-motion: reduce)');
    const pointer = { x: -1000, y: -1000 };
    const listeners = new AbortController();
    let width = 0, height = 0, dots = [], frame = 0, last = 0, time = 0;
    let visible = true, paused = false, disposed = false;
    const moving = () => !disposed && !paused && !reduced.matches && visible && !document.hidden;

    // A halftone padlock: dots on a grid, kept where they fall inside the
    // shackle or the body and outside the keyhole.
    function insideLock(x, y, cx, top, size) {
        const bodyW = size * 0.78, bodyH = size * 0.58, bodyTop = top + size * 0.42;
        const r = size * 0.052;
        // Body: a rounded rectangle.
        const bx = Math.abs(x - cx) - (bodyW / 2 - r);
        const by = Math.abs(y - (bodyTop + bodyH / 2)) - (bodyH / 2 - r);
        const inBody = Math.hypot(Math.max(bx, 0), Math.max(by, 0)) + Math.min(Math.max(bx, by), 0) <= r;
        // Keyhole: a circle over a tapering slot.
        const kx = x - cx, ky = y - (bodyTop + bodyH * 0.42);
        const inKeyhole = Math.hypot(kx, ky) < size * 0.075
            || (ky > 0 && ky < size * 0.19 && Math.abs(kx) < size * (0.03 + ky / size * 0.12));
        if (inBody) return !inKeyhole;
        // Shackle: the upper half of a ring standing on the body.
        const sx = x - cx, sy = y - bodyTop;
        const d = Math.hypot(sx, sy);
        const outer = size * 0.3, inner = size * 0.19;
        if (sy <= 0) return d <= outer && d >= inner;
        return sy < size * 0.02 && Math.abs(sx) <= outer && Math.abs(sx) >= inner;
    }

    function resize() {
        width = hero.clientWidth;
        height = hero.clientHeight;
        const dpr = Math.min(devicePixelRatio || 1, 2);
        canvas.width = Math.round(width * dpr);
        canvas.height = Math.round(height * dpr);
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

        const size = Math.min(height * 0.86, width * 0.72, 760);
        const cx = width / 2, top = height * 0.5 - size * 0.52;
        const gap = width < 640 ? 8 : 10;
        dots = [];
        for (let y = top; y < top + size; y += gap) {
            for (let x = cx - size / 2; x < cx + size / 2; x += gap) {
                if (!insideLock(x, y, cx, top, size)) continue;
                // Fade toward the edge of the mark, the way a halftone thins out.
                const edge = Math.hypot((x - cx) / size, (y - (top + size * 0.55)) / size);
                dots.push({
                    x, y, dx: 0, dy: 0, vx: 0, vy: 0,
                    base: Math.max(0.08, 0.5 - edge * 0.55),
                    size: 1.15 + Math.random() * 0.55,
                    phase: Math.random() * Math.PI * 2,
                });
            }
        }
        draw(0);
    }

    // One fill per alpha bucket instead of one per dot: at this count the
    // per-call overhead dominates, not the rasterising.
    const ALPHA_STEPS = 16;
    const buckets = new Array(ALPHA_STEPS);

    function draw(dt) {
        ctx.clearRect(0, 0, width, height);
        const light = getComputedStyle(hero).getPropertyValue('--vault-light').trim() === '1';
        ctx.fillStyle = light ? '#12304d' : '#8fcaff';
        const ink = light ? 1.4 : 1;
        buckets.fill(null);
        for (const p of dots) {
            if (dt) {
                const dx = p.x + p.dx - pointer.x;
                const dy = p.y + p.dy - pointer.y;
                const distance = Math.hypot(dx, dy);
                const force = Math.max(0, 1 - distance / 140) * 2.4;
                const step = dt * 60;
                p.vx = (p.vx + dx / Math.max(distance, 1) * force * step - p.dx * 0.03 * step) * Math.pow(0.86, step);
                p.vy = (p.vy + dy / Math.max(distance, 1) * force * step - p.dy * 0.03 * step) * Math.pow(0.86, step);
                p.dx += p.vx * step;
                p.dy += p.vy * step;
            }
            // A slow shimmer rolls down the mark, so it reads as alive at rest.
            const shimmer = 0.75 + 0.25 * Math.sin(time * 1.1 - p.y * 0.012 + p.phase * 0.3);
            const alpha = p.base * shimmer;
            const bucket = Math.min(ALPHA_STEPS - 1, alpha * ALPHA_STEPS | 0);
            const path = buckets[bucket] ?? (buckets[bucket] = new Path2D());
            const x = p.x + p.dx, y = p.y + p.dy;
            // Without the moveTo every arc would be joined to the previous one.
            path.moveTo(x + p.size, y);
            path.arc(x, y, p.size, 0, Math.PI * 2);
        }
        for (let i = 0; i < ALPHA_STEPS; i++) {
            if (!buckets[i]) continue;
            ctx.globalAlpha = Math.min(1, (i + 0.5) / ALPHA_STEPS * ink);
            ctx.fill(buckets[i]);
        }
        ctx.globalAlpha = 1;
    }

    function tick(now) {
        frame = 0;
        if (!moving()) return;
        const dt = last ? Math.min((now - last) / 1000, 0.033) : 0;
        last = now;
        time += dt;
        draw(dt);
        frame = requestAnimationFrame(tick);
    }

    function sync() {
        cancelAnimationFrame(frame);
        frame = 0;
        last = 0;
        if (reduced.matches) {
            dots.forEach(p => { p.dx = p.dy = p.vx = p.vy = 0; });
        }
        // A stopped loop still shows the mark: paused, off-screen or reduced
        // motion all leave the last frame standing rather than an empty canvas.
        if (moving()) frame = requestAnimationFrame(tick);
        else draw(0);
    }

    hero.addEventListener('pointermove', event => {
        if (!moving() || event.pointerType === 'touch') return;
        const bounds = hero.getBoundingClientRect();
        pointer.x = event.clientX - bounds.left;
        pointer.y = event.clientY - bounds.top;
    }, { signal: listeners.signal, passive: true });
    hero.addEventListener('pointerleave', () => {
        pointer.x = pointer.y = -1000;
    }, { signal: listeners.signal });
    canvas.addEventListener('enveil-motion', event => {
        paused = event.detail;
        hero.classList.toggle('vault-paused', paused);
        pointer.x = pointer.y = -1000;
        sync();
    }, { signal: listeners.signal });
    document.addEventListener('visibilitychange', sync, { signal: listeners.signal });
    reduced.addEventListener('change', sync, { signal: listeners.signal });
    const sizeObserver = new ResizeObserver(resize);
    sizeObserver.observe(hero);
    const intersection = new IntersectionObserver(([entry]) => {
        visible = entry.isIntersecting || entry.intersectionRatio > 0;
        sync();
    });
    intersection.observe(hero);
    const themeObserver = new MutationObserver(() => { if (!moving()) draw(0); });
    themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });

    window.__enveilHeroCleanup = () => {
        disposed = true;
        cancelAnimationFrame(frame);
        listeners.abort();
        sizeObserver.disconnect();
        intersection.disconnect();
        themeObserver.disconnect();
        delete window.__enveilHeroCleanup;
    };
    resize();
    sync();
})();
