// Build-time tool (compiled separately by build.ps1, NOT part of the installer EXE):
// rasterizes assets\fjord.svg (viewBox 0 0 200 200, path elements with M/L/Q/Z
// commands only) into a multi-size 32bpp ICO file.
//
// Usage: icotool.exe <input.svg> <output.ico> [comma-separated-sizes]
//
// Quadratic Bezier (Q) segments are converted to cubic Beziers:
//   C1 = P0 + 2/3 * (Q - P0),  C2 = P3 + 2/3 * (Q - P3)
// Each subpath (M ... Z or M ... next M) becomes its own GraphicsPath so that
// subpaths are never connected by stray segments. The ICO contains 32bpp
// BMP-style entries (BITMAPINFOHEADER, doubled height, bottom-up BGRA pixels
// + zeroed AND mask) for the requested sizes (default 256/128/64/48/32/16).

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;

namespace FjordSetup.Tools
{
    internal sealed class SvgPath
    {
        public string D;
        public Color Fill = Color.Black; // SVG 1.1 default fill when omitted
        public bool HasFill = true;      // fill="none" -> HasFill=false
        public bool HasStroke;
        public Color StrokeColor;
        public float StrokeWidth = 1f;
        public bool RoundCap;
    }

    internal static class SvgParser
    {
        private static readonly Regex TagRe = new Regex("<path\\b[^>]*>", RegexOptions.IgnoreCase | RegexOptions.Singleline);
        private static readonly Regex AttrRe = new Regex("\\b([\\w:-]+)\\s*=\\s*\"([^\"]*)\"");

        public static List<SvgPath> Parse(string svg)
        {
            List<SvgPath> result = new List<SvgPath>();
            foreach (Match m in TagRe.Matches(svg))
            {
                Dictionary<string, string> attrs = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (Match a in AttrRe.Matches(m.Value))
                {
                    attrs[a.Groups[1].Value] = a.Groups[2].Value;
                }
                string d;
                if (!attrs.TryGetValue("d", out d) || string.IsNullOrEmpty(d))
                {
                    continue;
                }
                SvgPath p = new SvgPath();
                p.D = d;
                string fill;
                if (attrs.TryGetValue("fill", out fill))
                {
                    if (fill.Equals("none", StringComparison.OrdinalIgnoreCase))
                    {
                        p.HasFill = false;
                    }
                    else
                    {
                        p.Fill = ColorTranslator.FromHtml(fill);
                    }
                }
                string stroke;
                if (attrs.TryGetValue("stroke", out stroke) && !string.IsNullOrEmpty(stroke)
                    && !stroke.Equals("none", StringComparison.OrdinalIgnoreCase))
                {
                    p.HasStroke = true;
                    p.StrokeColor = ColorTranslator.FromHtml(stroke);
                }
                string sw;
                if (attrs.TryGetValue("stroke-width", out sw))
                {
                    float w;
                    if (float.TryParse(sw, NumberStyles.Float, CultureInfo.InvariantCulture, out w))
                    {
                        p.StrokeWidth = w;
                    }
                }
                string cap;
                if (attrs.TryGetValue("stroke-linecap", out cap))
                {
                    p.RoundCap = cap.Equals("round", StringComparison.OrdinalIgnoreCase);
                }
                result.Add(p);
            }
            return result;
        }
    }

    internal static class IcoBuilder
    {
        private const double ViewBox = 200.0;

        public static byte[] Build(IList<SvgPath> paths, int[] sizes)
        {
            List<byte[]> images = new List<byte[]>(sizes.Length);
            for (int i = 0; i < sizes.Length; i++)
            {
                images.Add(RenderIconImage(paths, sizes[i]));
            }
            List<int> order = new List<int>();
            for (int i = 0; i < sizes.Length; i++) order.Add(i);
            order.Sort(delegate(int a, int b) { return sizes[a].CompareTo(sizes[b]); });

            int count = images.Count;
            int offset = 6 + count * 16;
            int[] offsets = new int[count];
            for (int i = 0; i < count; i++)
            {
                offsets[i] = offset;
                offset += images[order[i]].Length;
            }

            using (MemoryStream ms = new MemoryStream(offset))
            using (BinaryWriter w = new BinaryWriter(ms))
            {
                w.Write((ushort)0);          // reserved
                w.Write((ushort)1);          // type = icon
                w.Write((ushort)count);
                for (int i = 0; i < count; i++)
                {
                    int idx = order[i];
                    int s = sizes[idx];
                    byte[] img = images[idx];
                    w.Write((byte)(s >= 256 ? 0 : s));
                    w.Write((byte)(s >= 256 ? 0 : s));
                    w.Write((byte)0);
                    w.Write((byte)0);
                    w.Write((ushort)1);
                    w.Write((ushort)32);
                    w.Write((uint)img.Length);
                    w.Write((uint)offsets[i]);
                }
                for (int i = 0; i < count; i++)
                {
                    w.Write(images[order[i]]);
                }
                w.Flush();
                return ms.ToArray();
            }
        }

        private static byte[] RenderIconImage(IList<SvgPath> paths, int size)
        {
            using (Bitmap bmp = new Bitmap(size, size, System.Drawing.Imaging.PixelFormat.Format32bppArgb))
            {
                using (Graphics g = Graphics.FromImage(bmp))
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                    g.Clear(Color.Transparent);
                    double scale = size / ViewBox;
                    g.Transform = new Matrix((float)scale, 0f, 0f, (float)scale, 0f, 0f);
                    foreach (SvgPath p in paths)
                    {
                        List<GraphicsPath> subs = BuildSubPaths(p.D);
                        foreach (GraphicsPath gp in subs)
                        {
                            using (gp)
                            {
                                if (p.HasFill)
                                {
                                    using (SolidBrush b = new SolidBrush(p.Fill))
                                    {
                                        g.FillPath(b, gp);
                                    }
                                }
                                if (p.HasStroke)
                                {
                                    using (Pen pen = new Pen(p.StrokeColor, p.StrokeWidth))
                                    {
                                        pen.StartCap = p.RoundCap ? LineCap.Round : LineCap.Flat;
                                        pen.EndCap = p.RoundCap ? LineCap.Round : LineCap.Flat;
                                        pen.LineJoin = LineJoin.Round;
                                        g.DrawPath(pen, gp);
                                    }
                                }
                            }
                        }
                    }
                }

                int stride = size * 4;
                byte[] pixels = new byte[stride * size];
                System.Drawing.Imaging.BitmapData bd = bmp.LockBits(
                    new Rectangle(0, 0, size, size),
                    System.Drawing.Imaging.ImageLockMode.ReadOnly,
                    System.Drawing.Imaging.PixelFormat.Format32bppArgb);
                try
                {
                    for (int y = 0; y < size; y++)
                    {
                        IntPtr srcRow = IntPtr.Add(bd.Scan0, y * bd.Stride);
                        byte[] row = new byte[stride];
                        System.Runtime.InteropServices.Marshal.Copy(srcRow, row, 0, stride);
                        int dstRow = (size - 1 - y) * stride;
                        Array.Copy(row, 0, pixels, dstRow, stride);
                    }
                }
                finally
                {
                    bmp.UnlockBits(bd);
                }

                int maskRowBytes = ((size + 31) / 32) * 4;
                byte[] mask = new byte[maskRowBytes * size];

                using (MemoryStream ms = new MemoryStream(40 + pixels.Length + mask.Length))
                using (BinaryWriter w = new BinaryWriter(ms))
                {
                    w.Write((uint)40);
                    w.Write((int)size);
                    w.Write((int)(size * 2));
                    w.Write((ushort)1);
                    w.Write((ushort)32);
                    w.Write((uint)0);
                    w.Write((uint)0);
                    w.Write((int)0);
                    w.Write((int)0);
                    w.Write((uint)0);
                    w.Write((uint)0);
                    w.Write(pixels);
                    w.Write(mask);
                    w.Flush();
                    return ms.ToArray();
                }
            }
        }

        private static List<GraphicsPath> BuildSubPaths(string d)
        {
            List<GraphicsPath> subs = new List<GraphicsPath>();
            GraphicsPath gp = null;
            PointF cur = PointF.Empty;
            PointF subStart = PointF.Empty;
            int i = 0;
            while (i < d.Length)
            {
                while (i < d.Length && (d[i] == ' ' || d[i] == ',' || d[i] == '\t' || d[i] == '\n' || d[i] == '\r')) i++;
                if (i >= d.Length) break;
                char c = d[i];
                if (!IsCommand(c)) { i++; continue; }
                i++;
                if (c == 'Z' || c == 'z')
                {
                    if (gp != null)
                    {
                        gp.CloseFigure();
                        subs.Add(gp);
                        gp = null;
                    }
                    cur = subStart;
                    continue;
                }

                List<float> vals = new List<float>();
                while (i < d.Length && !IsCommand(d[i]))
                {
                    int s0 = i;
                    while (i < d.Length && IsNumberChar(d[i])) i++;
                    string tok = d.Substring(s0, i - s0).Trim();
                    if (tok.Length > 0)
                    {
                        float v;
                        if (!float.TryParse(tok, NumberStyles.Float, CultureInfo.InvariantCulture, out v))
                        {
                            throw new InvalidDataException("Bad number in path data: '" + tok + "'");
                        }
                        vals.Add(v);
                    }
                    while (i < d.Length && (d[i] == ' ' || d[i] == ',')) i++;
                }

                switch (char.ToUpperInvariant(c))
                {
                    case 'M':
                        if (gp != null)
                        {
                            subs.Add(gp);
                            gp = null;
                        }
                        if (vals.Count < 2) throw new InvalidDataException("M needs 2 numbers");
                        cur = new PointF(vals[0], vals[1]);
                        subStart = cur;
                        gp = new GraphicsPath();
                        break;
                    case 'L':
                        if (gp == null) throw new InvalidDataException("L without preceding M");
                        for (int k = 0; k + 1 < vals.Count; k += 2)
                        {
                            PointF np = new PointF(vals[k], vals[k + 1]);
                            gp.AddLine(cur, np);
                            cur = np;
                        }
                        break;
                    case 'Q':
                        if (gp == null) throw new InvalidDataException("Q without preceding M");
                        for (int k = 0; k + 3 < vals.Count; k += 4)
                        {
                            PointF q = new PointF(vals[k], vals[k + 1]);
                            PointF p3 = new PointF(vals[k + 2], vals[k + 3]);
                            gp.AddBezier(cur, QuadToC1(cur, q), QuadToC2(p3, q), p3);
                            cur = p3;
                        }
                        break;
                    default:
                        throw new InvalidDataException("Unsupported path command: " + c);
                }
            }
            if (gp != null) subs.Add(gp);
            return subs;
        }

        private static PointF QuadToC1(PointF p0, PointF q)
        {
            return new PointF(
                p0.X + (float)(2.0 / 3.0) * (q.X - p0.X),
                p0.Y + (float)(2.0 / 3.0) * (q.Y - p0.Y));
        }

        private static PointF QuadToC2(PointF p3, PointF q)
        {
            return new PointF(
                p3.X + (float)(2.0 / 3.0) * (q.X - p3.X),
                p3.Y + (float)(2.0 / 3.0) * (q.Y - p3.Y));
        }

        private static bool IsCommand(char c)
        {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        }

        private static bool IsNumberChar(char c)
        {
            return (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '+' || c == 'e' || c == 'E';
        }
    }

    internal static class IcoTool
    {
        public static int Main(string[] args)
        {
            if (args.Length < 2 || args.Length > 3)
            {
                Console.Error.WriteLine("Usage: icotool.exe <input.svg> <output.ico> [sizes]");
                return 2;
            }
            try
            {
                string svg = File.ReadAllText(args[0]);
                List<SvgPath> paths = SvgParser.Parse(svg);
                if (paths.Count == 0)
                {
                    Console.Error.WriteLine("ERROR: no <path> elements found in " + args[0]);
                    return 1;
                }
                int[] sizes = new int[] { 256, 128, 64, 48, 32, 16 };
                if (args.Length == 3 && !string.IsNullOrEmpty(args[2]))
                {
                    string[] parts = args[2].Split(',');
                    sizes = new int[parts.Length];
                    for (int i = 0; i < parts.Length; i++)
                    {
                        sizes[i] = int.Parse(parts[i].Trim(), CultureInfo.InvariantCulture);
                    }
                }
                byte[] ico = IcoBuilder.Build(paths, sizes);
                File.WriteAllBytes(args[1], ico);
                Console.WriteLine("PASS icotool: " + args[1] + " (" + ico.Length + " bytes, "
                    + paths.Count + " paths)");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("ERROR: " + ex.Message);
                return 1;
            }
        }
    }
}
