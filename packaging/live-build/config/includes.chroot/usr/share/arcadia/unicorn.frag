#version 120
uniform float u_time;
uniform vec2 u_resolution;

void main() {
    // Normalize coordinates and adjust for screen aspect ratio
    vec2 st = gl_FragCoord.xy / u_resolution.xy;
    st = st * 2.0 - 1.0;
    st.x *= u_resolution.x / u_resolution.y;

    // Animate a breathing/pulsing effect
    float pulse = sin(u_time * 4.0) * 0.03 + 0.02;

    // Mathematical shape of a stylized unicorn horn (triangle/cone)
    float horn = max(abs(st.x) * 4.0 + st.y, -st.y) - 0.2;

    // Calculate the neon glow (inverse distance field)
    float glow = 0.015 / abs(horn + pulse);

    // Apply Arcadia cyberpunk/neon colors (Cyan/Mint)
    vec3 color = vec3(glow * 0.2, glow * 0.8, glow * 0.9);

    gl_FragColor = vec4(color, 1.0);
}
