//! Лёгкий рендерер живого графика трафика (Приём / Отдача) в RGBA-буфер для `slint::Image`.
//! Без внешних графических зависимостей и без unsafe.

use slint::{Image, Rgba8Pixel, SharedPixelBuffer};

const W: usize = 340;
const H: usize = 92;

pub fn render_sparkline(down: &[f32], up: &[f32], dark: bool) -> Image {
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(W as u32, H as u32);
    let pixels = buf.make_mut_slice();

    // Прозрачный фон + едва заметная базовая линия снизу.
    let base_line = if dark {
        Rgba8Pixel::new(37, 52, 64, 150)
    } else {
        Rgba8Pixel::new(214, 229, 233, 210)
    };
    for x in 0..W {
        pixels[(H - 2) * W + x] = base_line;
    }

    let max_val = down
        .iter()
        .chain(up.iter())
        .copied()
        .fold(1024.0_f32, f32::max);

    let good = if dark {
        (93u8, 227u8, 189u8)
    } else {
        (0u8, 117u8, 97u8)
    };
    let bad = if dark {
        (255u8, 195u8, 113u8)
    } else {
        (171u8, 81u8, 4u8)
    };

    draw_series(pixels, up, max_val, bad, 1.8, false);
    draw_series(pixels, down, max_val, good, 2.4, true);

    Image::from_rgba8(buf)
}

fn draw_series(
    pixels: &mut [Rgba8Pixel],
    data: &[f32],
    max_val: f32,
    color: (u8, u8, u8),
    thickness: f32,
    fill_under: bool,
) {
    if data.len() < 2 {
        return;
    }
    let n = data.len();
    let pad_top = 8.0_f32;
    let pad_bot = 6.0_f32;
    let usable_h = (H as f32) - pad_top - pad_bot;

    let point = |i: usize| -> (f32, f32) {
        let x = (i as f32) * ((W - 1) as f32) / ((n - 1) as f32);
        let norm = (data[i] / max_val).clamp(0.0, 1.0);
        let y = (H as f32 - pad_bot) - norm * usable_h;
        (x, y)
    };

    if fill_under {
        for x in 0..W {
            let t = (x as f32) * ((n - 1) as f32) / ((W - 1) as f32);
            let i0 = (t.floor() as usize).min(n - 2);
            let frac = t - (i0 as f32);
            let (_, y0) = point(i0);
            let (_, y1) = point(i0 + 1);
            let y_top = (y0 + (y1 - y0) * frac).ceil().max(0.0) as usize;
            for y in y_top..(H - 2) {
                let depth = 1.0 - ((y - y_top) as f32 / (H as f32)).clamp(0.0, 1.0);
                let alpha = (depth * 42.0) as u8;
                blend(&mut pixels[y * W + x], color.0, color.1, color.2, alpha);
            }
        }
    }

    for i in 0..(n - 1) {
        let (x0, y0) = point(i);
        let (x1, y1) = point(i + 1);
        draw_aa_segment(pixels, x0, y0, x1, y1, color, thickness);
    }
}

fn draw_aa_segment(
    pixels: &mut [Rgba8Pixel],
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    color: (u8, u8, u8),
    thickness: f32,
) {
    let dx = x1 - x0;
    let dy = y1 - y0;
    let len_sq = dx * dx + dy * dy;
    let half = thickness * 0.5;
    let min_x = (x0.min(x1) - half - 1.5).floor().max(0.0) as usize;
    let max_x = (x0.max(x1) + half + 1.5).ceil().min((W - 1) as f32) as usize;
    let min_y = (y0.min(y1) - half - 1.5).floor().max(0.0) as usize;
    let max_y = (y0.max(y1) + half + 1.5).ceil().min((H - 1) as f32) as usize;

    for y in min_y..=max_y {
        for x in min_x..=max_x {
            let px = x as f32;
            let py = y as f32;
            let t = if len_sq > 1e-6 {
                (((px - x0) * dx + (py - y0) * dy) / len_sq).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let cx = x0 + t * dx;
            let cy = y0 + t * dy;
            let dist = ((px - cx).powi(2) + (py - cy).powi(2)).sqrt();
            let cov = (half + 0.75 - dist).clamp(0.0, 1.0);
            if cov > 0.01 {
                blend(
                    &mut pixels[y * W + x],
                    color.0,
                    color.1,
                    color.2,
                    (cov * 255.0) as u8,
                );
            }
        }
    }
}

fn blend(dst: &mut Rgba8Pixel, r: u8, g: u8, b: u8, a: u8) {
    if a == 0 {
        return;
    }
    let sa = a as f32 / 255.0;
    let da = dst.a as f32 / 255.0;
    let out_a = sa + da * (1.0 - sa);
    if out_a <= 0.0 {
        return;
    }
    let mix = |sc: u8, dc: u8| -> u8 {
        ((sc as f32 * sa + dc as f32 * da * (1.0 - sa)) / out_a)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    dst.r = mix(r, dst.r);
    dst.g = mix(g, dst.g);
    dst.b = mix(b, dst.b);
    dst.a = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
}
