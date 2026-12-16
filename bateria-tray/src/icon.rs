//! Dibuja el icono de la bandeja: un cuadrado redondeado del color del nivel
//! con el porcentaje del dispositivo más urgente. Sin fuentes ni imágenes:
//! píxeles a mano, así no hay recursos que cargar.

/// Dígitos de 3×5 píxeles; cada fila son 3 bits (el más alto a la izquierda).
const GLYPHS: [[u8; 5]; 11] = [
    [0b111, 0b101, 0b101, 0b101, 0b111], // 0
    [0b010, 0b110, 0b010, 0b010, 0b111], // 1
    [0b111, 0b001, 0b111, 0b100, 0b111], // 2
    [0b111, 0b001, 0b111, 0b001, 0b111], // 3
    [0b101, 0b101, 0b111, 0b001, 0b001], // 4
    [0b111, 0b100, 0b111, 0b001, 0b111], // 5
    [0b111, 0b100, 0b111, 0b101, 0b111], // 6
    [0b111, 0b001, 0b001, 0b001, 0b001], // 7
    [0b111, 0b101, 0b111, 0b101, 0b111], // 8
    [0b111, 0b101, 0b111, 0b001, 0b111], // 9
    [0b000, 0b000, 0b111, 0b000, 0b000], // -
];
const DASH: usize = 10;

pub const GREEN: u32 = 0x2E9E44;
pub const AMBER: u32 = 0xD98E04;
pub const RED: u32 = 0xD32F2F;
pub const BLUE: u32 = 0x1E88E5;
pub const GREY: u32 = 0x6B7280;
const WHITE: u32 = 0xFFFFFF;

pub fn color_for(level: Option<u8>, charging: bool) -> u32 {
    match level {
        None => GREY,
        Some(_) if charging => BLUE,
        Some(l) if l <= 20 => RED,
        Some(l) if l <= 50 => AMBER,
        Some(_) => GREEN,
    }
}

/// Píxeles ARGB (0xAARRGGBB, sin premultiplicar), de arriba abajo.
pub fn render(size: u32, level: Option<u8>, charging: bool) -> Vec<u32> {
    let size = size.max(8);
    let n = size as usize;
    let mut px = vec![0u32; n * n];
    let bg = color_for(level, charging);

    // Fondo con esquinas redondeadas y antialias por supermuestreo 4×4.
    let r = size as f32 / 5.0;
    let s = size as f32;
    for y in 0..n {
        for x in 0..n {
            let mut hits = 0u32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let fx = x as f32 + (sx as f32 + 0.5) / 4.0;
                    let fy = y as f32 + (sy as f32 + 0.5) / 4.0;
                    let cx = fx.clamp(r, s - r);
                    let cy = fy.clamp(r, s - r);
                    if (fx - cx).powi(2) + (fy - cy).powi(2) <= r * r {
                        hits += 1;
                    }
                }
            }
            if hits > 0 {
                let a = hits * 255 / 16;
                px[y * n + x] = (a << 24) | bg;
            }
        }
    }

    // Texto: "37", "100" o "-".
    let glyphs: Vec<usize> = match level {
        Some(l) => l
            .min(100)
            .to_string()
            .bytes()
            .map(|b| (b - b'0') as usize)
            .collect(),
        None => vec![DASH],
    };
    let cols = glyphs.len() as u32 * 4 - 1; // 3 px por dígito + 1 de separación
    let margin = (size / 16).max(1);
    let avail = size - 2 * margin;
    let scale = (avail / cols).min(avail / 5).max(1);
    let w = cols * scale;
    let h = 5 * scale;
    let x0 = (size.saturating_sub(w)) / 2;
    let y0 = (size.saturating_sub(h)) / 2;
    for (i, g) in glyphs.iter().enumerate() {
        let gx = x0 + i as u32 * 4 * scale;
        for (row, bits) in GLYPHS[*g].iter().enumerate() {
            for col in 0..3u32 {
                if bits & (0b100 >> col) == 0 {
                    continue;
                }
                for dy in 0..scale {
                    for dx in 0..scale {
                        let x = (gx + col * scale + dx) as usize;
                        let y = (y0 + row as u32 * scale + dy) as usize;
                        if x < n && y < n {
                            px[y * n + x] = 0xFF00_0000 | WHITE;
                        }
                    }
                }
            }
        }
    }
    px
}

#[cfg(test)]
mod tests {
    use super::*;

    fn white_pixels(px: &[u32]) -> usize {
        px.iter().filter(|p| **p == 0xFFFF_FFFF).count()
    }

    #[test]
    fn sizes_and_colors() {
        for size in [16, 20, 24, 32, 48] {
            let px = render(size, Some(37), false);
            assert_eq!(px.len(), (size * size) as usize);
            assert_eq!(px[0] >> 24, 0, "la esquina debe ser transparente");
            let top = px[(size / 2) as usize]; // borde superior, fuera del texto
            assert_eq!(top, 0xFF00_0000 | AMBER);
            assert!(white_pixels(&px) > 0);
        }
        assert_eq!(color_for(Some(10), false), RED);
        assert_eq!(color_for(Some(10), true), BLUE);
        assert_eq!(color_for(Some(90), false), GREEN);
        assert_eq!(color_for(None, false), GREY);
    }

    #[test]
    fn three_digits_fit_in_16px() {
        let px = render(16, Some(100), false);
        // "100" a escala 1: el 1 tiene 8 píxeles y el 0, 12 → 32.
        assert_eq!(white_pixels(&px), 32);
    }

    #[test]
    fn two_digits_scale_up() {
        let px = render(16, Some(88), false);
        // "88" a escala 2: 2 × 13 píxeles × 4.
        assert_eq!(white_pixels(&px), 104);
    }
}
