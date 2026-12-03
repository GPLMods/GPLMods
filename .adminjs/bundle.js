(function (React, adminjs, designSystem) {
  'use strict';

  function _interopDefault (e) { return e && e.__esModule ? e : { default: e }; }

  var React__default = /*#__PURE__*/_interopDefault(React);

  const api = new adminjs.ApiClient();

  /* ─── colour tokens ─── */
  const C = {
    bg: '#0a0a0a',
    surface: '#131313',
    surfaceAlt: '#1a1a1a',
    border: '#2a2a2a',
    borderHover: '#3a3a3a',
    gold: '#FFD700',
    goldDim: 'rgba(255,215,0,0.15)',
    goldGlow: 'rgba(255,215,0,0.35)',
    blue: '#2196F3',
    green: '#43a047',
    purple: '#9C27B0',
    red: '#e53935',
    orange: '#FF9800',
    text: '#ffffff',
    textMuted: '#e2e8f0',
    textDim: '#cbd5e1'
  };

  /* ─── platform chart colours ─── */
  const PLATFORM_COLORS = ['#A4C639', '#0078D6', '#21759B', '#FF9800', '#9C27B0', '#e53935', '#43a047', '#FFD700'];

  /* ─── reusable card style ─── */
  const cardStyle = accentColor => ({
    backgroundColor: C.surface,
    borderRadius: '16px',
    border: `1px solid ${C.border}`,
    borderLeft: accentColor ? `4px solid ${accentColor}` : `1px solid ${C.border}`,
    padding: 'clamp(16px, 2.5vw, 24px)',
    transition: 'all 0.25s ease',
    cursor: 'default',
    boxSizing: 'border-box'
  });

  /* ─── Inline SVG Area Chart ─── */
  const AreaChart = ({
    data,
    width = 500,
    height = 170,
    color = C.gold
  }) => {
    if (!data || data.length === 0) return null;
    const maxVal = Math.max(...data.map(d => d.value), 1);
    const padX = 35;
    const padY = 16;
    const chartW = width - padX * 2;
    const chartH = height - padY * 2;
    const points = data.map((d, i) => ({
      x: padX + i / Math.max(data.length - 1, 1) * chartW,
      y: padY + chartH - d.value / maxVal * chartH
    }));
    const linePath = points.map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x},${p.y}`).join(' ');
    const areaPath = `${linePath} L${points[points.length - 1].x},${padY + chartH} L${points[0].x},${padY + chartH} Z`;

    // Grid lines
    const gridLines = [0, 0.25, 0.5, 0.75, 1].map(pct => {
      const y = padY + chartH - pct * chartH;
      const label = Math.round(pct * maxVal);
      return {
        y,
        label
      };
    });
    const step = data.length > 8 ? Math.ceil(data.length / 5) : 1;
    return /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        width: '100%',
        overflow: 'hidden'
      }
    }, /*#__PURE__*/React__default.default.createElement("svg", {
      width: "100%",
      height: height,
      viewBox: `0 0 ${width} ${height}`,
      preserveAspectRatio: "none",
      style: {
        display: 'block',
        maxWidth: '100%'
      }
    }, /*#__PURE__*/React__default.default.createElement("defs", null, /*#__PURE__*/React__default.default.createElement("linearGradient", {
      id: "areaFill",
      x1: "0",
      y1: "0",
      x2: "0",
      y2: "1"
    }, /*#__PURE__*/React__default.default.createElement("stop", {
      offset: "0%",
      stopColor: color,
      stopOpacity: "0.35"
    }), /*#__PURE__*/React__default.default.createElement("stop", {
      offset: "100%",
      stopColor: color,
      stopOpacity: "0.02"
    }))), gridLines.map((g, i) => /*#__PURE__*/React__default.default.createElement("g", {
      key: i
    }, /*#__PURE__*/React__default.default.createElement("line", {
      x1: padX,
      y1: g.y,
      x2: width - padX,
      y2: g.y,
      stroke: C.border,
      strokeWidth: "1",
      strokeDasharray: "3 3"
    }), /*#__PURE__*/React__default.default.createElement("text", {
      x: padX - 6,
      y: g.y + 4,
      fill: "#94a3b8",
      fontSize: "9",
      fontFamily: "'Poppins', sans-serif",
      textAnchor: "end"
    }, g.label))), /*#__PURE__*/React__default.default.createElement("path", {
      d: areaPath,
      fill: "url(#areaFill)"
    }), /*#__PURE__*/React__default.default.createElement("path", {
      d: linePath,
      fill: "none",
      stroke: color,
      strokeWidth: "2.5",
      strokeLinejoin: "round",
      strokeLinecap: "round"
    }), points.map((p, i) => {
      const showLabel = i === 0 || i === data.length - 1 || i % step === 0;
      return /*#__PURE__*/React__default.default.createElement("g", {
        key: i
      }, /*#__PURE__*/React__default.default.createElement("circle", {
        cx: p.x,
        cy: p.y,
        r: "3",
        fill: C.bg,
        stroke: color,
        strokeWidth: "2"
      }), showLabel && /*#__PURE__*/React__default.default.createElement("text", {
        x: p.x,
        y: padY + chartH + 14,
        fill: "#cbd5e1",
        fontSize: "9",
        fontFamily: "'Poppins', sans-serif",
        textAnchor: "middle"
      }, data[i].label));
    })));
  };

  /* ─── Inline SVG Donut Chart ─── */
  const DonutChart = ({
    data,
    size = 200
  }) => {
    if (!data || data.length === 0) return null;
    const total = data.reduce((s, d) => s + d.value, 0);
    if (total === 0) return null;
    const cx = size / 2;
    const cy = size / 2;
    const outerR = size / 2 - 10;
    const innerR = outerR * 0.6;
    let cumAngle = -Math.PI / 2;
    const slices = data.map((d, i) => {
      const angle = d.value / total * Math.PI * 2;
      const startAngle = cumAngle;
      cumAngle += angle;
      const endAngle = cumAngle;
      const x1 = cx + outerR * Math.cos(startAngle);
      const y1 = cy + outerR * Math.sin(startAngle);
      const x2 = cx + outerR * Math.cos(endAngle);
      const y2 = cy + outerR * Math.sin(endAngle);
      const ix1 = cx + innerR * Math.cos(endAngle);
      const iy1 = cy + innerR * Math.sin(endAngle);
      const ix2 = cx + innerR * Math.cos(startAngle);
      const iy2 = cy + innerR * Math.sin(startAngle);
      const largeArc = angle > Math.PI ? 1 : 0;
      const color = PLATFORM_COLORS[i % PLATFORM_COLORS.length];
      const path = `M${x1},${y1} A${outerR},${outerR} 0 ${largeArc} 1 ${x2},${y2} L${ix1},${iy1} A${innerR},${innerR} 0 ${largeArc} 0 ${ix2},${iy2} Z`;
      return {
        path,
        color,
        name: d.name,
        value: d.value,
        pct: Math.round(d.value / total * 100)
      };
    });
    return /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        alignItems: 'center',
        gap: '24px',
        flexWrap: 'wrap',
        justifyContent: 'center'
      }
    }, /*#__PURE__*/React__default.default.createElement("svg", {
      width: size,
      height: size,
      viewBox: `0 0 ${size} ${size}`
    }, slices.map((s, i) => /*#__PURE__*/React__default.default.createElement("path", {
      key: i,
      d: s.path,
      fill: s.color,
      stroke: C.bg,
      strokeWidth: "2"
    }, /*#__PURE__*/React__default.default.createElement("title", null, s.name, ": ", s.value, " (", s.pct, "%)"))), /*#__PURE__*/React__default.default.createElement("text", {
      x: cx,
      y: cy - 6,
      fill: C.text,
      fontSize: "22",
      fontWeight: "bold",
      textAnchor: "middle"
    }, total), /*#__PURE__*/React__default.default.createElement("text", {
      x: cx,
      y: cy + 14,
      fill: C.textMuted,
      fontSize: "10",
      textAnchor: "middle"
    }, "TOTAL")), /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        flexDirection: 'column',
        gap: '6px'
      }
    }, slices.map((s, i) => /*#__PURE__*/React__default.default.createElement("div", {
      key: i,
      style: {
        display: 'flex',
        alignItems: 'center',
        gap: '8px',
        fontSize: '12px'
      }
    }, /*#__PURE__*/React__default.default.createElement("span", {
      style: {
        width: 12,
        height: 12,
        borderRadius: '3px',
        backgroundColor: s.color,
        display: 'inline-block',
        flexShrink: 0
      }
    }), /*#__PURE__*/React__default.default.createElement("span", {
      style: {
        color: C.text
      }
    }, s.name), /*#__PURE__*/React__default.default.createElement("span", {
      style: {
        color: C.textDim,
        marginLeft: 'auto'
      }
    }, s.value, " (", s.pct, "%)")))));
  };

  /* ─── Stat Card ─── */
  const StatCard = ({
    icon,
    label,
    value,
    delta,
    deltaLabel,
    accentColor
  }) => /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
    style: {
      ...cardStyle(accentColor),
      flex: '1',
      minWidth: '220px'
    },
    onMouseEnter: e => {
      e.currentTarget.style.borderColor = accentColor || C.borderHover;
      e.currentTarget.style.transform = 'translateY(-2px)';
      e.currentTarget.style.boxShadow = `0 8px 24px rgba(0,0,0,0.4)`;
    },
    onMouseLeave: e => {
      e.currentTarget.style.borderColor = C.border;
      e.currentTarget.style.borderLeftColor = accentColor;
      e.currentTarget.style.transform = 'translateY(0)';
      e.currentTarget.style.boxShadow = 'none';
    }
  }, /*#__PURE__*/React__default.default.createElement("div", {
    style: {
      display: 'flex',
      alignItems: 'center',
      gap: '8px',
      marginBottom: '14px'
    }
  }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
    icon: icon,
    color: accentColor
  }), /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
    style: {
      color: C.textMuted,
      fontSize: '11px',
      fontWeight: 700,
      textTransform: 'uppercase',
      letterSpacing: '0.08em'
    }
  }, label)), /*#__PURE__*/React__default.default.createElement(designSystem.H2, {
    style: {
      color: C.text,
      margin: '0 0 8px 0',
      fontSize: '2.2rem'
    }
  }, value), delta !== undefined && /*#__PURE__*/React__default.default.createElement("div", {
    style: {
      display: 'flex',
      alignItems: 'center',
      gap: '6px'
    }
  }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
    icon: "ArrowUp",
    size: 14,
    color: C.green
  }), /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
    style: {
      color: C.green,
      fontSize: '13px',
      fontWeight: 600
    }
  }, "+", delta, " ", deltaLabel || 'this month')));

  /* ─── Action Badge Card ─── */
  const ActionCard = ({
    icon,
    label,
    count,
    accentColor,
    resourceId
  }) => /*#__PURE__*/React__default.default.createElement("a", {
    href: `/admin/resources/${resourceId}`,
    style: {
      textDecoration: 'none',
      flex: '1',
      minWidth: '180px'
    }
  }, /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
    style: {
      ...cardStyle(accentColor),
      display: 'flex',
      alignItems: 'center',
      gap: '16px'
    },
    onMouseEnter: e => {
      e.currentTarget.style.borderColor = accentColor;
      e.currentTarget.style.transform = 'translateY(-2px)';
      e.currentTarget.style.boxShadow = `0 6px 20px rgba(0,0,0,0.3)`;
    },
    onMouseLeave: e => {
      e.currentTarget.style.borderColor = C.border;
      e.currentTarget.style.borderLeftColor = accentColor;
      e.currentTarget.style.transform = 'translateY(0)';
      e.currentTarget.style.boxShadow = 'none';
    }
  }, /*#__PURE__*/React__default.default.createElement("div", {
    style: {
      width: 44,
      height: 44,
      borderRadius: '12px',
      backgroundColor: `${accentColor}15`,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      flexShrink: 0
    }
  }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
    icon: icon,
    size: 22,
    color: accentColor
  })), /*#__PURE__*/React__default.default.createElement("div", null, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
    style: {
      color: C.textMuted,
      fontSize: '11px',
      fontWeight: 600,
      textTransform: 'uppercase',
      letterSpacing: '0.06em'
    }
  }, label), /*#__PURE__*/React__default.default.createElement(designSystem.H5, {
    style: {
      color: count > 0 ? accentColor : C.textDim,
      margin: '4px 0 0 0'
    }
  }, count)), /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
    icon: "ChevronRight",
    color: C.textDim,
    style: {
      marginLeft: 'auto'
    }
  })));

  /* ─── Format date nicely ─── */
  const fmtDate = d => {
    if (!d) return '—';
    const dt = new Date(d);
    return dt.toLocaleDateString('en-US', {
      month: 'short',
      day: 'numeric',
      year: 'numeric'
    });
  };

  /* ─── Status badge color ─── */
  const statusColor = s => {
    if (!s) return C.textDim;
    const lower = s.toLowerCase();
    if (lower === 'approved' || lower === 'active') return C.green;
    if (lower === 'pending') return C.orange;
    if (lower === 'rejected') return C.red;
    return C.textMuted;
  };

  /* ================================================
     MAIN DASHBOARD COMPONENT
     ================================================ */
  const CustomDashboard = () => {
    const [data, setData] = React.useState(null);
    const [loading, setLoading] = React.useState(true);
    const [error, setError] = React.useState(null);
    React.useEffect(() => {
      api.getDashboard().then(response => {
        setData(response.data || {});
        setLoading(false);
      }).catch(fetchError => {
        console.error('Dashboard fetch error:', fetchError);
        setError('Failed to load dashboard data.');
        setLoading(false);
      });
    }, []);
    if (loading) {
      return /*#__PURE__*/React__default.default.createElement("div", {
        style: {
          minHeight: '100vh',
          backgroundColor: C.bg,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center'
        }
      }, /*#__PURE__*/React__default.default.createElement("div", {
        style: {
          textAlign: 'center'
        }
      }, /*#__PURE__*/React__default.default.createElement("div", {
        style: {
          width: 40,
          height: 40,
          border: `3px solid ${C.border}`,
          borderTopColor: C.gold,
          borderRadius: '50%',
          animation: 'spin 1s linear infinite',
          margin: '0 auto 16px'
        }
      }), /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
        style: {
          color: C.textMuted
        }
      }, "Loading dashboard..."), /*#__PURE__*/React__default.default.createElement("style", null, `@keyframes spin { to { transform: rotate(360deg); } }`)));
    }
    if (error) {
      return /*#__PURE__*/React__default.default.createElement("div", {
        style: {
          minHeight: '100vh',
          backgroundColor: C.bg,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center'
        }
      }, /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
        style: {
          ...cardStyle(C.red),
          maxWidth: 400,
          textAlign: 'center'
        }
      }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
        icon: "AlertTriangle",
        size: 32,
        color: C.red
      }), /*#__PURE__*/React__default.default.createElement(designSystem.H5, {
        style: {
          color: C.red,
          margin: '16px 0 8px'
        }
      }, error), /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
        style: {
          color: C.textMuted
        }
      }, "Check the server logs for details.")));
    }
    const stats = data?.stats || {};
    const actionRequired = data?.actionRequired || {};
    const modsByPlatform = data?.modsByPlatform || [];
    const userGrowthData = data?.userGrowthData || [];
    const recentUsers = data?.recentUsers || [];
    const recentMods = data?.recentMods || [];

    // Prepare chart data
    const growthChartData = userGrowthData.map(d => ({
      label: d.date,
      value: d.users
    }));
    const now = new Date();
    const greeting = now.getHours() < 12 ? 'Good morning' : now.getHours() < 18 ? 'Good afternoon' : 'Good evening';
    return /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        backgroundColor: C.bg,
        minHeight: '100vh',
        padding: 'clamp(16px, 3vw, 32px) clamp(14px, 3vw, 36px)',
        fontFamily: "'Poppins', sans-serif"
      }
    }, /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        flexWrap: 'wrap',
        justifyContent: 'space-between',
        alignItems: 'center',
        gap: '16px',
        paddingBottom: '24px',
        borderBottom: `1px solid ${C.border}`,
        marginBottom: '28px'
      }
    }, /*#__PURE__*/React__default.default.createElement("div", null, /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin",
      style: {
        textDecoration: 'none',
        display: 'inline-flex',
        alignItems: 'center',
        cursor: 'pointer'
      }
    }, /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        alignItems: 'center',
        flexWrap: 'wrap',
        gap: '10px'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.H2, {
      style: {
        margin: 0,
        display: 'inline-flex',
        alignItems: 'center',
        gap: '8px',
        fontFamily: "'Poppins', sans-serif"
      }
    }, /*#__PURE__*/React__default.default.createElement("span", {
      style: {
        color: C.gold,
        textShadow: `0 0 20px ${C.goldGlow}`,
        fontWeight: 800
      }
    }, "GPL"), /*#__PURE__*/React__default.default.createElement("span", {
      style: {
        color: '#ffffff',
        textShadow: '0 0 15px rgba(255, 255, 255, 0.4)',
        fontWeight: 700
      }
    }, "Mods")), /*#__PURE__*/React__default.default.createElement("span", {
      style: {
        color: '#ffd700',
        fontSize: '11px',
        fontWeight: 600,
        background: 'rgba(255, 215, 0, 0.12)',
        padding: '4px 10px',
        borderRadius: '20px',
        border: '1px solid rgba(255, 215, 0, 0.35)',
        fontFamily: "'Poppins', sans-serif",
        letterSpacing: '0.04em',
        textTransform: 'uppercase'
      }
    }, "Admin Dashboard"))), /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#f1f5f9',
        marginTop: '8px',
        fontSize: '14px',
        fontWeight: 400,
        fontFamily: "'Poppins', sans-serif",
        lineHeight: 1.5
      }
    }, greeting, "! Here's your platform overview for ", now.toLocaleDateString('en-US', {
      weekday: 'long',
      month: 'long',
      day: 'numeric',
      year: 'numeric'
    }), ".")), /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        flexWrap: 'wrap',
        alignItems: 'center',
        gap: '8px',
        maxWidth: '100%',
        marginTop: '6px'
      }
    }, /*#__PURE__*/React__default.default.createElement("a", {
      href: "/dashboard",
      style: {
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px',
        color: C.gold,
        backgroundColor: C.goldDim,
        border: `1px solid ${C.gold}`,
        padding: '7px 12px',
        borderRadius: '8px',
        textDecoration: 'none',
        fontWeight: 600,
        fontSize: '12px',
        lineHeight: 1.4,
        transition: 'all 0.2s',
        fontFamily: "'Poppins', sans-serif",
        flexShrink: 0
      },
      onMouseEnter: e => {
        e.currentTarget.style.backgroundColor = 'rgba(255,215,0,0.25)';
      },
      onMouseLeave: e => {
        e.currentTarget.style.backgroundColor = C.goldDim;
      },
      title: "Go Back To User Dashboard"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "ArrowLeft",
      size: 13
    }), " Dashboard"), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin/reports",
      style: {
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px',
        color: '#ff6b6b',
        backgroundColor: 'rgba(229,57,53,0.12)',
        border: '1px solid rgba(229,57,53,0.3)',
        padding: '7px 12px',
        borderRadius: '8px',
        textDecoration: 'none',
        fontWeight: 600,
        fontSize: '12px',
        lineHeight: 1.4,
        transition: 'all 0.2s',
        flexShrink: 0
      },
      onMouseEnter: e => {
        e.currentTarget.style.backgroundColor = 'rgba(229,57,53,0.25)';
      },
      onMouseLeave: e => {
        e.currentTarget.style.backgroundColor = 'rgba(229,57,53,0.12)';
      },
      title: "Moderation & Mod Reports Console"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Flag",
      size: 13
    }), " Reports"), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin/support",
      style: {
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px',
        color: '#64b5f6',
        backgroundColor: 'rgba(33,150,243,0.12)',
        border: '1px solid rgba(33,150,243,0.3)',
        padding: '7px 12px',
        borderRadius: '8px',
        textDecoration: 'none',
        fontWeight: 600,
        fontSize: '12px',
        lineHeight: 1.4,
        transition: 'all 0.2s',
        flexShrink: 0
      },
      onMouseEnter: e => {
        e.currentTarget.style.backgroundColor = 'rgba(33,150,243,0.25)';
      },
      onMouseLeave: e => {
        e.currentTarget.style.backgroundColor = 'rgba(33,150,243,0.12)';
      },
      title: "Live Support & Inquiries Console"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "HelpCircle",
      size: 13
    }), " Support"), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin/status",
      target: "_blank",
      rel: "noopener noreferrer",
      style: {
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px',
        color: '#81c784',
        backgroundColor: 'rgba(67,160,71,0.12)',
        border: '1px solid rgba(67,160,71,0.3)',
        padding: '7px 12px',
        borderRadius: '8px',
        textDecoration: 'none',
        fontWeight: 600,
        fontSize: '12px',
        lineHeight: 1.4,
        transition: 'all 0.2s',
        flexShrink: 0
      },
      onMouseEnter: e => {
        e.currentTarget.style.backgroundColor = 'rgba(67,160,71,0.25)';
      },
      onMouseLeave: e => {
        e.currentTarget.style.backgroundColor = 'rgba(67,160,71,0.12)';
      },
      title: "Live Server Diagnostics & Health"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Activity",
      size: 13
    }), " Diagnostics"), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin/music",
      style: {
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px',
        color: '#ba68c8',
        backgroundColor: 'rgba(186,104,200,0.12)',
        border: '1px solid rgba(186,104,200,0.3)',
        padding: '7px 12px',
        borderRadius: '8px',
        textDecoration: 'none',
        fontWeight: 600,
        fontSize: '12px',
        lineHeight: 1.4,
        transition: 'all 0.2s',
        flexShrink: 0
      },
      onMouseEnter: e => {
        e.currentTarget.style.backgroundColor = 'rgba(186,104,200,0.25)';
      },
      onMouseLeave: e => {
        e.currentTarget.style.backgroundColor = 'rgba(186,104,200,0.12)';
      },
      title: "Music & Playlist Manager"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Music",
      size: 13
    }), " Music"), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin/events",
      style: {
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px',
        color: '#ffb74d',
        backgroundColor: 'rgba(255,152,0,0.12)',
        border: '1px solid rgba(255,152,0,0.3)',
        padding: '7px 12px',
        borderRadius: '8px',
        textDecoration: 'none',
        fontWeight: 600,
        fontSize: '12px',
        lineHeight: 1.4,
        transition: 'all 0.2s',
        flexShrink: 0
      },
      onMouseEnter: e => {
        e.currentTarget.style.backgroundColor = 'rgba(255,152,0,0.25)';
      },
      onMouseLeave: e => {
        e.currentTarget.style.backgroundColor = 'rgba(255,152,0,0.12)';
      },
      title: "Regional Events & Festivals"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Calendar",
      size: 13
    }), " Events"), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin/mailbox",
      style: {
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px',
        color: '#38bdf8',
        backgroundColor: 'rgba(56,189,248,0.12)',
        border: '1px solid rgba(56,189,248,0.3)',
        padding: '7px 12px',
        borderRadius: '8px',
        textDecoration: 'none',
        fontWeight: 600,
        fontSize: '12px',
        lineHeight: 1.4,
        transition: 'all 0.2s',
        flexShrink: 0
      },
      onMouseEnter: e => {
        e.currentTarget.style.backgroundColor = 'rgba(56,189,248,0.25)';
      },
      onMouseLeave: e => {
        e.currentTarget.style.backgroundColor = 'rgba(56,189,248,0.12)';
      },
      title: "Unified Admin Mailbox, Auto-Replies, AI Drafts & Email Logs"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Mail",
      size: 13
    }), " Mailbox"), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/home",
      target: "_blank",
      rel: "noopener noreferrer",
      style: {
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px',
        color: '#ffffff',
        backgroundColor: C.surfaceAlt,
        border: `1px solid ${C.border}`,
        padding: '7px 12px',
        borderRadius: '8px',
        textDecoration: 'none',
        fontWeight: 600,
        fontSize: '12px',
        lineHeight: 1.4,
        transition: 'all 0.2s',
        flexShrink: 0
      },
      onMouseEnter: e => {
        e.currentTarget.style.borderColor = C.gold;
        e.currentTarget.style.color = C.gold;
      },
      onMouseLeave: e => {
        e.currentTarget.style.borderColor = C.border;
        e.currentTarget.style.color = '#ffffff';
      },
      title: "Open Live Public Site"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Globe",
      size: 13
    }), " Live Site"))), /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        flexWrap: 'wrap',
        gap: '16px',
        marginBottom: '24px'
      }
    }, /*#__PURE__*/React__default.default.createElement(StatCard, {
      icon: "Users",
      label: "Total Users",
      value: (stats.totalUsers || 0).toLocaleString(),
      delta: stats.newUsersThisMonth,
      accentColor: C.blue
    }), /*#__PURE__*/React__default.default.createElement(StatCard, {
      icon: "Cpu",
      label: "Bot & Tool Accounts",
      value: (stats.totalBotAccounts || 0).toLocaleString(),
      accentColor: "#a855f7"
    }), /*#__PURE__*/React__default.default.createElement(StatCard, {
      icon: "Package",
      label: "Total Mods",
      value: (stats.totalMods || 0).toLocaleString(),
      delta: stats.newModsThisMonth,
      accentColor: C.gold
    }), /*#__PURE__*/React__default.default.createElement(StatCard, {
      icon: "Download",
      label: "Total Downloads",
      value: (stats.totalDownloads || 0).toLocaleString(),
      accentColor: C.green
    }), /*#__PURE__*/React__default.default.createElement(StatCard, {
      icon: "Eye",
      label: "Total Views",
      value: (stats.totalViews || 0).toLocaleString(),
      accentColor: C.purple
    })), /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        ...cardStyle('#a855f7'),
        marginBottom: '24px',
        display: 'flex',
        flexWrap: 'wrap',
        alignItems: 'center',
        justifyContent: 'space-between',
        gap: '14px'
      }
    }, /*#__PURE__*/React__default.default.createElement("div", null, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#22d3ee',
        fontSize: '12px',
        fontWeight: 700,
        textTransform: 'uppercase',
        letterSpacing: '0.06em'
      }
    }, "Automation & Service Fleet"), /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: C.textMuted,
        fontSize: '13px',
        marginTop: '4px'
      }
    }, "Bot Role Accounts: ", /*#__PURE__*/React__default.default.createElement("strong", {
      style: {
        color: '#c084fc'
      }
    }, stats.botRoleAccounts || 0), " \u2022 Tool Accounts: ", /*#__PURE__*/React__default.default.createElement("strong", {
      style: {
        color: '#22d3ee'
      }
    }, stats.toolAccounts || 0), " \u2022 Total Automated Accounts: ", /*#__PURE__*/React__default.default.createElement("strong", {
      style: {
        color: C.gold
      }
    }, stats.totalBotAccounts || 0))), /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        gap: '10px',
        flexWrap: 'wrap'
      }
    }, /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin/resources/User?filters.role=bot",
      style: {
        padding: '7px 14px',
        borderRadius: '8px',
        background: 'rgba(168,85,247,0.16)',
        border: '1px solid rgba(168,85,247,0.55)',
        color: '#e9d5ff',
        fontSize: '12px',
        fontWeight: 600,
        textDecoration: 'none'
      }
    }, "Filter Bot Role (", stats.botRoleAccounts || 0, ")"), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin/resources/User?filters.isBot=true",
      style: {
        padding: '7px 14px',
        borderRadius: '8px',
        background: 'rgba(34,211,238,0.14)',
        border: '1px solid rgba(34,211,238,0.5)',
        color: '#a5f3fc',
        fontSize: '12px',
        fontWeight: 600,
        textDecoration: 'none'
      }
    }, "All Bot & Tool Flags (", stats.totalBotAccounts || 0, ")"))), /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        flexWrap: 'wrap',
        gap: '14px',
        marginBottom: '32px'
      }
    }, /*#__PURE__*/React__default.default.createElement(ActionCard, {
      icon: "Flag",
      label: "Pending Reports",
      count: actionRequired.pendingReports || 0,
      accentColor: C.red,
      resourceId: "Report"
    }), /*#__PURE__*/React__default.default.createElement(ActionCard, {
      icon: "CheckSquare",
      label: "Pending Approvals",
      count: actionRequired.pendingApprovals || 0,
      accentColor: C.orange,
      resourceId: "File"
    }), /*#__PURE__*/React__default.default.createElement(ActionCard, {
      icon: "HelpCircle",
      label: "Open Tickets",
      count: actionRequired.openTickets || 0,
      accentColor: C.blue,
      resourceId: "SupportTicket"
    })), /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        flexWrap: 'wrap',
        gap: '20px',
        marginBottom: '32px'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      style: {
        ...cardStyle(),
        flex: '2 1 320px',
        minWidth: 0,
        width: '100%'
      }
    }, /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        alignItems: 'center',
        gap: '8px',
        marginBottom: '18px'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Activity",
      color: C.gold
    }), /*#__PURE__*/React__default.default.createElement(designSystem.H5, {
      style: {
        color: C.text,
        margin: 0,
        fontFamily: "'Poppins', sans-serif"
      }
    }, "User Growth"), /*#__PURE__*/React__default.default.createElement(designSystem.Badge, {
      style: {
        marginLeft: '8px',
        backgroundColor: C.goldDim,
        color: C.gold,
        border: 'none',
        fontFamily: "'Poppins', sans-serif"
      }
    }, "30 days")), growthChartData.length > 0 ? /*#__PURE__*/React__default.default.createElement(AreaChart, {
      data: growthChartData,
      color: C.gold,
      width: 500,
      height: 170
    }) : /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        height: 160,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: C.textDim,
        fontFamily: "'Poppins', sans-serif"
      }
    }, "No user signups in the last 30 days."))), /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      style: {
        ...cardStyle(),
        flex: '1 1 280px',
        minWidth: 0,
        width: '100%'
      }
    }, /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        alignItems: 'center',
        gap: '8px',
        marginBottom: '18px'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "PieChart",
      color: C.blue
    }), /*#__PURE__*/React__default.default.createElement(designSystem.H5, {
      style: {
        color: C.text,
        margin: 0,
        fontFamily: "'Poppins', sans-serif"
      }
    }, "Mods by Platform")), modsByPlatform.length > 0 ? /*#__PURE__*/React__default.default.createElement(DonutChart, {
      data: modsByPlatform,
      size: 180
    }) : /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        height: 160,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: C.textDim,
        fontFamily: "'Poppins', sans-serif"
      }
    }, "No platform data available.")))), /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        flexWrap: 'wrap',
        gap: '20px',
        marginBottom: '32px'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      style: {
        ...cardStyle(),
        flex: '1 1 320px',
        minWidth: 0,
        width: '100%'
      }
    }, /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        alignItems: 'center',
        gap: '8px',
        marginBottom: '18px'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Users",
      color: C.blue
    }), /*#__PURE__*/React__default.default.createElement(designSystem.H5, {
      style: {
        color: C.text,
        margin: 0,
        fontFamily: "'Poppins', sans-serif"
      }
    }, "Recent Users"), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin/resources/User",
      style: {
        marginLeft: 'auto',
        color: C.gold,
        fontSize: '12px',
        textDecoration: 'none',
        fontWeight: 600,
        fontFamily: "'Poppins', sans-serif"
      }
    }, "View All \u2192")), recentUsers.length > 0 ? /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        overflowX: 'auto',
        width: '100%',
        WebkitOverflowScrolling: 'touch'
      }
    }, /*#__PURE__*/React__default.default.createElement("table", {
      style: {
        width: '100%',
        borderCollapse: 'collapse',
        minWidth: '300px'
      }
    }, /*#__PURE__*/React__default.default.createElement("thead", null, /*#__PURE__*/React__default.default.createElement("tr", {
      style: {
        borderBottom: `1px solid ${C.border}`
      }
    }, /*#__PURE__*/React__default.default.createElement("th", {
      style: {
        textAlign: 'left',
        padding: '8px 0',
        color: '#94a3b8',
        fontSize: '11px',
        textTransform: 'uppercase',
        letterSpacing: '0.06em',
        fontWeight: 600
      }
    }, "Username"), /*#__PURE__*/React__default.default.createElement("th", {
      style: {
        textAlign: 'left',
        padding: '8px 0',
        color: '#94a3b8',
        fontSize: '11px',
        textTransform: 'uppercase',
        letterSpacing: '0.06em',
        fontWeight: 600
      }
    }, "Role"), /*#__PURE__*/React__default.default.createElement("th", {
      style: {
        textAlign: 'right',
        padding: '8px 0',
        color: '#94a3b8',
        fontSize: '11px',
        textTransform: 'uppercase',
        letterSpacing: '0.06em',
        fontWeight: 600
      }
    }, "Joined"))), /*#__PURE__*/React__default.default.createElement("tbody", null, recentUsers.map((u, i) => /*#__PURE__*/React__default.default.createElement("tr", {
      key: i,
      style: {
        borderBottom: `1px solid ${C.border}`
      }
    }, /*#__PURE__*/React__default.default.createElement("td", {
      style: {
        padding: '10px 0',
        color: C.text,
        fontSize: '13px',
        fontWeight: 500
      }
    }, u.username), /*#__PURE__*/React__default.default.createElement("td", {
      style: {
        padding: '10px 0'
      }
    }, /*#__PURE__*/React__default.default.createElement("span", {
      style: {
        fontSize: '11px',
        padding: '3px 8px',
        borderRadius: '6px',
        backgroundColor: u.role === 'owner' ? `${C.red}22` : u.role === 'admin' ? `${C.gold}20` : u.role === 'bot' ? 'rgba(168,85,247,0.22)' : `${C.blue}20`,
        color: u.role === 'owner' ? C.red : u.role === 'admin' ? C.gold : u.role === 'bot' ? '#22d3ee' : C.blue,
        fontWeight: 600
      }
    }, u.role || 'user')), /*#__PURE__*/React__default.default.createElement("td", {
      style: {
        padding: '10px 0',
        color: C.textMuted,
        fontSize: '12px',
        textAlign: 'right'
      }
    }, fmtDate(u.date))))))) : /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: C.textDim,
        textAlign: 'center',
        padding: '20px 0'
      }
    }, "No recent users.")), /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      style: {
        ...cardStyle(),
        flex: '1 1 320px',
        minWidth: 0,
        width: '100%'
      }
    }, /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        alignItems: 'center',
        gap: '8px',
        marginBottom: '18px'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Package",
      color: C.gold
    }), /*#__PURE__*/React__default.default.createElement(designSystem.H5, {
      style: {
        color: C.text,
        margin: 0,
        fontFamily: "'Poppins', sans-serif"
      }
    }, "Recent Mods"), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin/resources/File",
      style: {
        marginLeft: 'auto',
        color: C.gold,
        fontSize: '12px',
        textDecoration: 'none',
        fontWeight: 600,
        fontFamily: "'Poppins', sans-serif"
      }
    }, "View All \u2192")), recentMods.length > 0 ? /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        overflowX: 'auto',
        width: '100%',
        WebkitOverflowScrolling: 'touch'
      }
    }, /*#__PURE__*/React__default.default.createElement("table", {
      style: {
        width: '100%',
        borderCollapse: 'collapse',
        minWidth: '300px'
      }
    }, /*#__PURE__*/React__default.default.createElement("thead", null, /*#__PURE__*/React__default.default.createElement("tr", {
      style: {
        borderBottom: `1px solid ${C.border}`
      }
    }, /*#__PURE__*/React__default.default.createElement("th", {
      style: {
        textAlign: 'left',
        padding: '8px 0',
        color: '#94a3b8',
        fontSize: '11px',
        textTransform: 'uppercase',
        letterSpacing: '0.06em',
        fontWeight: 600
      }
    }, "Name"), /*#__PURE__*/React__default.default.createElement("th", {
      style: {
        textAlign: 'left',
        padding: '8px 0',
        color: '#94a3b8',
        fontSize: '11px',
        textTransform: 'uppercase',
        letterSpacing: '0.06em',
        fontWeight: 600
      }
    }, "Platform"), /*#__PURE__*/React__default.default.createElement("th", {
      style: {
        textAlign: 'left',
        padding: '8px 0',
        color: '#94a3b8',
        fontSize: '11px',
        textTransform: 'uppercase',
        letterSpacing: '0.06em',
        fontWeight: 600
      }
    }, "Status"), /*#__PURE__*/React__default.default.createElement("th", {
      style: {
        textAlign: 'right',
        padding: '8px 0',
        color: '#94a3b8',
        fontSize: '11px',
        textTransform: 'uppercase',
        letterSpacing: '0.06em',
        fontWeight: 600
      }
    }, "Added"))), /*#__PURE__*/React__default.default.createElement("tbody", null, recentMods.map((m, i) => /*#__PURE__*/React__default.default.createElement("tr", {
      key: i,
      style: {
        borderBottom: `1px solid ${C.border}`
      }
    }, /*#__PURE__*/React__default.default.createElement("td", {
      style: {
        padding: '10px 0',
        color: C.text,
        fontSize: '13px',
        fontWeight: 500,
        maxWidth: '180px',
        overflow: 'hidden',
        textOverflow: 'ellipsis',
        whiteSpace: 'nowrap'
      }
    }, m.name), /*#__PURE__*/React__default.default.createElement("td", {
      style: {
        padding: '10px 0'
      }
    }, /*#__PURE__*/React__default.default.createElement("span", {
      style: {
        fontSize: '11px',
        padding: '3px 8px',
        borderRadius: '6px',
        backgroundColor: `${C.blue}20`,
        color: C.blue,
        fontWeight: 600,
        textTransform: 'uppercase'
      }
    }, m.category || '—')), /*#__PURE__*/React__default.default.createElement("td", {
      style: {
        padding: '10px 0'
      }
    }, /*#__PURE__*/React__default.default.createElement("span", {
      style: {
        fontSize: '11px',
        padding: '3px 8px',
        borderRadius: '6px',
        backgroundColor: `${statusColor(m.status)}20`,
        color: statusColor(m.status),
        fontWeight: 600,
        textTransform: 'capitalize'
      }
    }, m.status || '—')), /*#__PURE__*/React__default.default.createElement("td", {
      style: {
        padding: '10px 0',
        color: C.textMuted,
        fontSize: '12px',
        textAlign: 'right'
      }
    }, fmtDate(m.date))))))) : /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: C.textDim,
        textAlign: 'center',
        padding: '20px 0'
      }
    }, "No recent mods."))), /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        flexWrap: 'wrap',
        justifyContent: 'space-between',
        alignItems: 'center',
        gap: '14px',
        paddingTop: '20px',
        borderTop: `1px solid ${C.border}`
      }
    }, /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin",
      style: {
        textDecoration: 'none'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#ffffff',
        fontSize: '13px',
        cursor: 'pointer',
        fontFamily: "'Poppins', sans-serif"
      }
    }, /*#__PURE__*/React__default.default.createElement("span", {
      style: {
        color: C.gold,
        fontWeight: 700
      }
    }, "GPL"), " ", /*#__PURE__*/React__default.default.createElement("span", {
      style: {
        color: '#ffffff',
        fontWeight: 600
      }
    }, "Mods"), " \u2022 Admin Panel v2.5")), /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        display: 'flex',
        flexWrap: 'wrap',
        gap: '8px'
      }
    }, /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin/resources/User",
      style: {
        color: '#ffffff',
        backgroundColor: 'rgba(255,255,255,0.06)',
        border: '1px solid rgba(255,255,255,0.1)',
        padding: '5px 12px',
        borderRadius: '8px',
        fontSize: '12px',
        textDecoration: 'none',
        fontWeight: 500,
        fontFamily: "'Poppins', sans-serif"
      }
    }, "Users"), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin/resources/File",
      style: {
        color: '#ffffff',
        backgroundColor: 'rgba(255,255,255,0.06)',
        border: '1px solid rgba(255,255,255,0.1)',
        padding: '5px 12px',
        borderRadius: '8px',
        fontSize: '12px',
        textDecoration: 'none',
        fontWeight: 500,
        fontFamily: "'Poppins', sans-serif"
      }
    }, "Mods"), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin/resources/Report",
      style: {
        color: '#ffffff',
        backgroundColor: 'rgba(255,255,255,0.06)',
        border: '1px solid rgba(255,255,255,0.1)',
        padding: '5px 12px',
        borderRadius: '8px',
        fontSize: '12px',
        textDecoration: 'none',
        fontWeight: 500,
        fontFamily: "'Poppins', sans-serif"
      }
    }, "Reports"), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin/resources/SupportTicket",
      style: {
        color: '#ffffff',
        backgroundColor: 'rgba(255,255,255,0.06)',
        border: '1px solid rgba(255,255,255,0.1)',
        padding: '5px 12px',
        borderRadius: '8px',
        fontSize: '12px',
        textDecoration: 'none',
        fontWeight: 500,
        fontFamily: "'Poppins', sans-serif"
      }
    }, "Tickets"), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin/music",
      style: {
        color: '#ffffff',
        backgroundColor: 'rgba(255,255,255,0.06)',
        border: '1px solid rgba(255,255,255,0.1)',
        padding: '5px 12px',
        borderRadius: '8px',
        fontSize: '12px',
        textDecoration: 'none',
        fontWeight: 500,
        fontFamily: "'Poppins', sans-serif"
      }
    }, "Music"))));
  };

  const SidebarBranding = () => {
    return /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      flex: true,
      flexDirection: "column",
      alignItems: "center",
      justifyContent: "center",
      p: "lg",
      style: {
        borderBottom: '1px solid #2a2a2a',
        backgroundColor: '#0a0a0a',
        padding: '20px 16px',
        position: 'relative',
        overflow: 'hidden'
      }
    }, /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        position: 'absolute',
        bottom: 0,
        left: '50%',
        transform: 'translateX(-50%)',
        width: '60%',
        height: '1px',
        background: 'linear-gradient(90deg, transparent, rgba(255,215,0,0.5), transparent)'
      }
    }), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin",
      style: {
        textDecoration: 'none',
        display: 'flex',
        alignItems: 'center',
        gap: '10px',
        cursor: 'pointer',
        transition: 'opacity 0.2s ease'
      },
      onMouseEnter: e => {
        e.currentTarget.style.opacity = '0.85';
      },
      onMouseLeave: e => {
        e.currentTarget.style.opacity = '1';
      }
    }, /*#__PURE__*/React__default.default.createElement("img", {
      src: "/images/team-logo.png",
      alt: "Logo",
      style: {
        height: '32px',
        width: '32px',
        objectFit: 'cover',
        borderRadius: '6px',
        filter: 'drop-shadow(0 0 6px rgba(255,215,0,0.3))'
      },
      onError: e => e.target.style.display = 'none'
    }), /*#__PURE__*/React__default.default.createElement("div", {
      style: {
        fontSize: '22px',
        fontWeight: 'bold',
        fontFamily: "'Poppins', sans-serif",
        display: 'flex',
        alignItems: 'baseline',
        gap: '4px'
      }
    }, /*#__PURE__*/React__default.default.createElement("span", {
      style: {
        color: '#FFD700',
        textShadow: '0 0 12px rgba(255, 215, 0, 0.4)'
      }
    }, "GPL"), /*#__PURE__*/React__default.default.createElement("span", {
      style: {
        color: '#c0c0c0',
        textShadow: '0 0 12px rgba(192, 192, 192, 0.5)'
      }
    }, "Mods"), /*#__PURE__*/React__default.default.createElement("span", {
      style: {
        fontSize: '9px',
        color: '#555',
        fontWeight: 600,
        marginLeft: '6px',
        letterSpacing: '0.05em'
      }
    }, "v2.5"))), /*#__PURE__*/React__default.default.createElement("a", {
      href: "/admin",
      style: {
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        gap: '8px',
        marginTop: '12px',
        padding: '6px 16px',
        width: '85%',
        borderRadius: '8px',
        backgroundColor: 'rgba(255, 215, 0, 0.08)',
        border: '1px solid rgba(255, 215, 0, 0.25)',
        color: '#FFD700',
        textDecoration: 'none',
        fontSize: '12px',
        fontWeight: 700,
        letterSpacing: '0.04em',
        textTransform: 'uppercase',
        transition: 'all 0.2s ease',
        cursor: 'pointer'
      },
      onMouseEnter: e => {
        e.currentTarget.style.backgroundColor = 'rgba(255, 215, 0, 0.2)';
        e.currentTarget.style.boxShadow = '0 0 14px rgba(255,215,0,0.3)';
      },
      onMouseLeave: e => {
        e.currentTarget.style.backgroundColor = 'rgba(255, 215, 0, 0.08)';
        e.currentTarget.style.boxShadow = 'none';
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Home",
      size: 13,
      color: "#FFD700"
    }), /*#__PURE__*/React__default.default.createElement("span", null, "Dashboard")));
  };

  const ActionRedirect = props => {
    const {
      record,
      action
    } = props;
    const sendNotice = adminjs.useNotice();
    let url = record?.params?.redirectUrl;
    if (!url && record && record.params) {
      const actionName = action?.name;
      const recId = record.params._id || record.id;
      const isVar = record.params.isVariant === true || record.params.isVariant === 'true';
      const masterId = record.params.masterFile;
      if (actionName === 'viewVariants' || !actionName && (isVar || masterId)) {
        if (isVar && masterId) {
          url = `/admin/resources/File/records/${masterId}/show`;
        } else if (recId) {
          url = `/admin/resources/File?filters.masterFile=${recId}`;
        }
      } else if (actionName === 'viewOnSite' && recId) {
        url = `/mods/${recId}`;
      } else if (actionName === 'viewVirusTotal') {
        const vtHash = record.params.virusTotalId || '';
        const vtAnalysis = record.params.virusTotalAnalysisId || '';
        const extUrl = record.params.externalDownloadUrl || record.params.directDownloadUrl || '';
        const isUrl = Boolean(vtHash.startsWith('u-') || vtAnalysis.startsWith('u-') || extUrl || record.params.fileKey === 'external-link');
        if (vtHash.startsWith('u-') || vtAnalysis.startsWith('u-')) {
          const raw = vtHash.startsWith('u-') ? vtHash : vtAnalysis;
          const clean = raw.lastIndexOf('-') > 2 ? raw.slice(2, raw.lastIndexOf('-')) : raw.slice(2);
          url = `https://www.virustotal.com/gui/url/${encodeURIComponent(clean)}`;
        } else if (isUrl && extUrl) {
          try {
            const b64 = window.btoa(unescape(encodeURIComponent(extUrl.trim()))).replace(/=+$/, '');
            url = `https://www.virustotal.com/gui/url/${encodeURIComponent(b64)}`;
          } catch (e) {
            url = vtHash ? `https://www.virustotal.com/gui/url/${encodeURIComponent(vtHash)}` : 'https://www.virustotal.com/';
          }
        } else if (isUrl && vtHash) {
          url = `https://www.virustotal.com/gui/url/${encodeURIComponent(vtHash)}`;
        } else if (vtHash.length === 64) {
          url = `https://www.virustotal.com/gui/file/${vtHash}`;
        } else if (vtAnalysis) {
          url = `https://www.virustotal.com/gui/file-analysis/${vtAnalysis}`;
        } else if (vtHash) {
          url = `https://www.virustotal.com/gui/file-analysis/${vtHash}`;
        } else {
          url = `https://www.virustotal.com/`;
        }
      }
    }
    React.useEffect(() => {
      if (!url) {
        sendNotice({
          message: 'Error: No redirect URL provided.',
          type: 'error'
        });
        return;
      }

      // Internal admin navigation: Redirect in the SAME tab so user is not stuck on spinner
      if (url.startsWith('/admin')) {
        window.location.href = url;
      } else {
        // External or frontend route: open in new tab, and restore previous history in admin tab
        window.open(url, '_blank');
        setTimeout(() => {
          if (window.history.length > 1) {
            window.history.back();
          } else if (record?.params?._id) {
            window.location.href = `/admin/resources/File/records/${record.params._id}/show`;
          }
        }, 600);
      }
    }, [record, url]);
    return /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      flex: true,
      flexDirection: "column",
      alignItems: "center",
      justifyContent: "center",
      p: "xxl"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Loader, null), /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      mt: "lg",
      variant: "h4"
    }, "Redirecting..."), url && /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      mt: "md"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Button, {
      size: "sm",
      variant: "primary",
      onClick: () => {
        window.location.href = url;
      },
      style: {
        cursor: 'pointer'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "ExternalLink",
      style: {
        marginRight: '6px'
      }
    }), "Click here if not redirected automatically")));
  };

  const DownloadInspector = props => {
    const {
      record
    } = props;
    const sendNotice = adminjs.useNotice();
    const [copied, setCopied] = React.useState(false);
    const [verifying, setVerifying] = React.useState(false);
    const [verificationResult, setVerificationResult] = React.useState(null);
    const [showDownloadConfirm, setShowDownloadConfirm] = React.useState(false);
    if (!record || !record.params) {
      return /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
        p: "xl",
        textAlign: "center"
      }, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
        variant: "h4"
      }, "No record data found."));
    }
    const fileId = record.params._id || record.id;
    const fileName = record.params.name || 'Mod File';
    const fileVersion = record.params.version || '1.0';
    const fileSize = record.params.fileSize || 'N/A';
    const externalUrl = record.params.externalDownloadUrl || '';
    const fileKey = record.params.fileKey || '';
    const directUrl = record.params.directDownloadUrl || '';
    const isMultiPart = record.params.isMultiPart === true || record.params.isMultiPart === 'true';

    // The primary valid download endpoint generated by the server
    const primaryDownloadUrl = `${window.location.origin}/download-file/${fileId}`;
    const handleCopy = urlToCopy => {
      if (!urlToCopy) return;
      navigator.clipboard.writeText(urlToCopy).then(() => {
        setCopied(true);
        sendNotice({
          message: 'Download URL copied to clipboard!',
          type: 'success'
        });
        setTimeout(() => setCopied(false), 3000);
      }).catch(() => {
        sendNotice({
          message: 'Failed to copy URL to clipboard.',
          type: 'error'
        });
      });
    };

    // Safely test/verify the download endpoint without triggering browser file download
    const handleVerifyEndpoint = async () => {
      setVerifying(true);
      setVerificationResult(null);
      try {
        // Using fetch with HEAD or abort controller to check status code without consuming body
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 6000);
        const response = await fetch(primaryDownloadUrl, {
          method: 'GET',
          signal: controller.signal,
          headers: {
            'Range': 'bytes=0-0'
          } // Only request 1 byte so file is never downloaded
        });
        clearTimeout(timeoutId);
        const isOk = response.status >= 200 && response.status < 400;
        const contentType = response.headers.get('content-type') || 'application/octet-stream';
        const contentLength = response.headers.get('content-length') || fileSize;
        setVerificationResult({
          status: response.status,
          statusText: response.statusText || (isOk ? 'OK' : 'Error'),
          isOk,
          contentType,
          contentLength,
          timestamp: new Date().toLocaleTimeString()
        });
        if (isOk) {
          sendNotice({
            message: `✓ Download route verified! HTTP ${response.status} (Valid & Reachable)`,
            type: 'success'
          });
        } else {
          sendNotice({
            message: `⚠️ Download route returned HTTP ${response.status}`,
            type: 'alert'
          });
        }
      } catch (err) {
        setVerificationResult({
          status: 'Error',
          statusText: err.name === 'AbortError' ? 'Timeout (Server responding slowly)' : err.message,
          isOk: false,
          timestamp: new Date().toLocaleTimeString()
        });
        sendNotice({
          message: `Verification check: ${err.message}`,
          type: 'error'
        });
      } finally {
        setVerifying(false);
      }
    };
    const handleConfirmDownload = () => {
      setShowDownloadConfirm(false);
      sendNotice({
        message: 'Initiating file download to your device...',
        type: 'info'
      });
      window.open(primaryDownloadUrl, '_blank');
    };
    const handleBack = () => {
      if (window.history.length > 1) {
        window.history.back();
      } else {
        window.location.href = `/admin/resources/File/records/${fileId}/show`;
      }
    };
    return /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      p: "xxl",
      style: {
        maxWidth: '840px',
        margin: '0 auto',
        fontFamily: "'Poppins', sans-serif"
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      p: "xl",
      style: {
        backgroundColor: '#161924',
        border: '1px solid rgba(255, 215, 0, 0.35)',
        borderRadius: '16px',
        boxShadow: '0 12px 35px rgba(0, 0, 0, 0.65)'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      flex: true,
      justifyContent: "space-between",
      alignItems: "center",
      mb: "xl"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Box, null, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      variant: "h3",
      style: {
        color: '#FFD700',
        margin: 0,
        fontWeight: 700
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Download",
      style: {
        marginRight: '10px'
      }
    }), "Download Inspector & URL Validator"), /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#aaa',
        fontSize: '13px',
        marginTop: '4px'
      }
    }, "Inspect, verify, copy or test download URLs safely without unwanted downloads")), /*#__PURE__*/React__default.default.createElement(designSystem.Button, {
      variant: "light",
      size: "sm",
      onClick: handleBack,
      style: {
        cursor: 'pointer'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "ArrowLeft",
      style: {
        marginRight: '6px'
      }
    }), "Back to Mod")), /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      p: "lg",
      mb: "xl",
      style: {
        backgroundColor: '#0e1017',
        borderRadius: '10px',
        border: '1px solid rgba(255, 255, 255, 0.08)'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      flex: true,
      justifyContent: "space-between",
      alignItems: "center",
      flexWrap: "wrap",
      style: {
        gap: '10px'
      }
    }, /*#__PURE__*/React__default.default.createElement("div", null, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#fff',
        fontSize: '16px',
        fontWeight: 600
      }
    }, fileName), /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#888',
        fontSize: '12px'
      }
    }, "ID: ", fileId)), /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      flex: true,
      style: {
        gap: '8px'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Badge, {
      variant: "primary",
      style: {
        backgroundColor: '#2a2f45',
        color: '#c0c6e0'
      }
    }, "v", fileVersion), /*#__PURE__*/React__default.default.createElement(designSystem.Badge, {
      variant: "info",
      style: {
        backgroundColor: '#1d3557',
        color: '#64b5f6'
      }
    }, "Size: ", fileSize), isMultiPart && /*#__PURE__*/React__default.default.createElement(designSystem.Badge, {
      variant: "warning",
      style: {
        backgroundColor: '#4a3800',
        color: '#ffd54f'
      }
    }, "Multi-Part File")))), /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      mb: "xl"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#FFD700',
        fontWeight: 600,
        fontSize: '13px',
        textTransform: 'uppercase',
        letterSpacing: '0.5px',
        marginBottom: '8px'
      }
    }, "Primary Verified Download Route:"), /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      p: "md",
      style: {
        backgroundColor: '#0b0c10',
        border: '1px solid #333',
        borderRadius: '8px',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        gap: '12px'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#00e5ff',
        fontFamily: 'monospace',
        fontSize: '13px',
        wordBreak: 'break-all'
      }
    }, primaryDownloadUrl), /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      flex: true,
      style: {
        gap: '8px',
        flexShrink: 0
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Button, {
      size: "sm",
      variant: "secondary",
      onClick: () => handleCopy(primaryDownloadUrl),
      style: {
        cursor: 'pointer',
        background: copied ? '#2ecc71' : undefined
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: copied ? 'Check' : 'Copy',
      style: {
        marginRight: '6px'
      }
    }), copied ? 'Copied' : 'Copy URL'), /*#__PURE__*/React__default.default.createElement(designSystem.Button, {
      size: "sm",
      variant: "primary",
      onClick: handleVerifyEndpoint,
      disabled: verifying,
      style: {
        backgroundColor: '#00c853',
        color: '#fff',
        fontWeight: 600,
        cursor: 'pointer'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: verifying ? 'Loader' : 'CheckCircle',
      style: {
        marginRight: '6px'
      }
    }), verifying ? 'Testing...' : 'Test Validity (Safe)'))), verificationResult && /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      mt: "md",
      p: "md",
      style: {
        backgroundColor: verificationResult.isOk ? 'rgba(0, 200, 83, 0.12)' : 'rgba(231, 76, 60, 0.15)',
        border: `1px solid ${verificationResult.isOk ? 'rgba(0, 200, 83, 0.4)' : 'rgba(231, 76, 60, 0.4)'}`,
        borderRadius: '8px'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      flex: true,
      justifyContent: "space-between",
      alignItems: "center"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: verificationResult.isOk ? '#2ecc71' : '#e74c3c',
        fontWeight: 600,
        fontSize: '13px'
      }
    }, verificationResult.isOk ? '✓ Route Verified Active & Healthy' : '⚠️ Verification Issue Detected'), /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#888',
        fontSize: '11px'
      }
    }, "Tested at ", verificationResult.timestamp)), /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#ccc',
        fontSize: '12px',
        marginTop: '4px'
      }
    }, "HTTP Status: ", /*#__PURE__*/React__default.default.createElement("strong", null, verificationResult.status, " ", verificationResult.statusText), " \u2022 Content-Type: ", /*#__PURE__*/React__default.default.createElement("strong", null, verificationResult.contentType), " \u2022 Safe Test (no local download triggered)"))), /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      mb: "lg"
    }, externalUrl && /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      mb: "md"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#bbb',
        fontSize: '12px',
        fontWeight: 600,
        marginBottom: '4px'
      }
    }, "External Cloud Mirror URL:"), /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      p: "sm",
      style: {
        backgroundColor: '#0b0c10',
        border: '1px solid #222',
        borderRadius: '6px',
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#ccc',
        fontSize: '12px',
        fontFamily: 'monospace',
        wordBreak: 'break-all'
      }
    }, externalUrl), /*#__PURE__*/React__default.default.createElement(designSystem.Button, {
      size: "sm",
      variant: "text",
      onClick: () => handleCopy(externalUrl),
      style: {
        cursor: 'pointer',
        color: '#FFD700'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Copy"
    })))), fileKey && /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      mb: "md"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#bbb',
        fontSize: '12px',
        fontWeight: 600,
        marginBottom: '4px'
      }
    }, "Backblaze B2 Storage Key:"), /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      p: "sm",
      style: {
        backgroundColor: '#0b0c10',
        border: '1px solid #222',
        borderRadius: '6px',
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#aaa',
        fontSize: '12px',
        fontFamily: 'monospace',
        wordBreak: 'break-all'
      }
    }, fileKey), /*#__PURE__*/React__default.default.createElement(designSystem.Button, {
      size: "sm",
      variant: "text",
      onClick: () => handleCopy(fileKey),
      style: {
        cursor: 'pointer',
        color: '#FFD700'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Copy"
    })))), directUrl && /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      mb: "md"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#bbb',
        fontSize: '12px',
        fontWeight: 600,
        marginBottom: '4px'
      }
    }, "Direct CDN / Cloudflare Passthrough:"), /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      p: "sm",
      style: {
        backgroundColor: '#0b0c10',
        border: '1px solid #222',
        borderRadius: '6px',
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#2ecc71',
        fontSize: '12px',
        fontFamily: 'monospace',
        wordBreak: 'break-all'
      }
    }, directUrl), /*#__PURE__*/React__default.default.createElement(designSystem.Button, {
      size: "sm",
      variant: "text",
      onClick: () => handleCopy(directUrl),
      style: {
        cursor: 'pointer',
        color: '#FFD700'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Copy"
    }))))), showDownloadConfirm && /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      p: "lg",
      mb: "lg",
      style: {
        backgroundColor: 'rgba(255, 193, 7, 0.1)',
        border: '1.5px solid #ffc107',
        borderRadius: '10px'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#ffd54f',
        fontWeight: 700,
        fontSize: '14px',
        marginBottom: '6px'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "AlertTriangle",
      style: {
        marginRight: '6px'
      }
    }), "Confirm Real Download"), /*#__PURE__*/React__default.default.createElement(designSystem.Text, {
      style: {
        color: '#eee',
        fontSize: '13px',
        marginBottom: '12px'
      }
    }, "You are about to start downloading the actual mod file (", fileName, ", ", fileSize, ") directly onto your computer. Are you sure?"), /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      flex: true,
      style: {
        gap: '10px'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Button, {
      size: "sm",
      variant: "primary",
      onClick: handleConfirmDownload,
      style: {
        backgroundColor: '#FFD700',
        color: '#000',
        fontWeight: 600,
        cursor: 'pointer'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Download",
      style: {
        marginRight: '6px'
      }
    }), "Yes, Download File to PC"), /*#__PURE__*/React__default.default.createElement(designSystem.Button, {
      size: "sm",
      variant: "light",
      onClick: () => setShowDownloadConfirm(false),
      style: {
        cursor: 'pointer'
      }
    }, "Cancel"))), /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      flex: true,
      justifyContent: "space-between",
      alignItems: "center",
      mt: "xl",
      pt: "lg",
      borderTop: "1px solid rgba(255, 255, 255, 0.08)"
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Button, {
      variant: "text",
      onClick: () => window.open(`/mods/${fileId}`, '_blank'),
      style: {
        color: '#64b5f6',
        cursor: 'pointer'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "ExternalLink",
      style: {
        marginRight: '6px'
      }
    }), "View Public Mod Page"), /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      flex: true,
      style: {
        gap: '10px'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Button, {
      variant: "light",
      onClick: handleBack,
      style: {
        cursor: 'pointer'
      }
    }, "Done"), /*#__PURE__*/React__default.default.createElement(designSystem.Button, {
      variant: "secondary",
      onClick: () => setShowDownloadConfirm(true),
      style: {
        cursor: 'pointer',
        borderColor: '#FFD700',
        color: '#FFD700'
      }
    }, /*#__PURE__*/React__default.default.createElement(designSystem.Icon, {
      icon: "Download",
      style: {
        marginRight: '6px'
      }
    }), "Download to Local Device...")))));
  };

  const VariantBadge = props => {
    const {
      record,
      property
    } = props;
    if (!record || !record.params || !property) return null;
    const isVariant = record.params[property.name];
    const isVar = isVariant === true || isVariant === 'true';
    const masterId = record.params.masterFile;
    const recordId = record.params._id || record.id;
    const handleClick = e => {
      e.preventDefault();
      e.stopPropagation();
      if (isVar && masterId) {
        window.location.href = `/admin/resources/File/records/${masterId}/show`;
      } else {
        window.location.href = `/admin/resources/File?filters.masterFile=${recordId}`;
      }
    };
    if (isVar) {
      return /*#__PURE__*/React__default.default.createElement("a", {
        href: masterId ? `/admin/resources/File/records/${masterId}/show` : '#',
        onClick: handleClick,
        title: masterId ? `Click to view Master App (${masterId})` : 'Variant Mod',
        className: "admin-custom-chip",
        "data-badge-val": "variant-child",
        style: {
          display: 'inline-flex',
          alignItems: 'center',
          gap: '6px',
          padding: '4px 11px',
          borderRadius: '20px',
          fontSize: '11px',
          fontWeight: 700,
          letterSpacing: '0.06em',
          textTransform: 'uppercase',
          background: 'linear-gradient(145deg, rgba(186, 104, 200, 0.28) 0%, rgba(65, 25, 75, 0.35) 100%)',
          color: '#e1bee7',
          border: '1px solid rgba(186, 104, 200, 0.7)',
          boxShadow: 'inset 0 1.5px 2px rgba(255, 255, 255, 0.2), 0 0 10px rgba(186, 104, 200, 0.3)',
          textShadow: '0 0 6px rgba(206, 147, 216, 0.4)',
          fontFamily: "'Poppins', sans-serif",
          textDecoration: 'none',
          cursor: 'pointer',
          transition: 'all 0.2s ease'
        },
        onMouseEnter: e => {
          e.currentTarget.style.transform = 'scale(1.05)';
          e.currentTarget.style.borderColor = '#ce93d8';
        },
        onMouseLeave: e => {
          e.currentTarget.style.transform = 'scale(1)';
          e.currentTarget.style.borderColor = 'rgba(186, 104, 200, 0.7)';
        }
      }, /*#__PURE__*/React__default.default.createElement("span", {
        style: {
          fontSize: '10px'
        }
      }, "\u26A1"), " Variant");
    }
    return /*#__PURE__*/React__default.default.createElement("a", {
      href: `/admin/resources/File?filters.masterFile=${recordId}`,
      onClick: handleClick,
      title: "Click to view all Variants of this Master Mod",
      className: "admin-custom-chip",
      "data-badge-val": "variant-master",
      style: {
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px',
        padding: '4px 11px',
        borderRadius: '20px',
        fontSize: '11px',
        fontWeight: 700,
        letterSpacing: '0.06em',
        textTransform: 'uppercase',
        background: 'linear-gradient(145deg, rgba(255, 215, 0, 0.25) 0%, rgba(90, 70, 15, 0.3) 100%)',
        color: '#FFD700',
        border: '1px solid rgba(255, 215, 0, 0.75)',
        boxShadow: 'inset 0 1.5px 2px rgba(255, 255, 255, 0.22), 0 0 10px rgba(255, 215, 0, 0.3)',
        textShadow: '0 0 6px rgba(255, 215, 0, 0.4)',
        fontFamily: "'Poppins', sans-serif",
        textDecoration: 'none',
        cursor: 'pointer',
        transition: 'all 0.2s ease'
      },
      onMouseEnter: e => {
        e.currentTarget.style.transform = 'scale(1.05)';
        e.currentTarget.style.borderColor = '#fff';
      },
      onMouseLeave: e => {
        e.currentTarget.style.transform = 'scale(1)';
        e.currentTarget.style.borderColor = 'rgba(255, 215, 0, 0.75)';
      }
    }, /*#__PURE__*/React__default.default.createElement("span", {
      style: {
        fontSize: '10px'
      }
    }, "\uD83D\uDC51"), " Master");
  };

  const AvatarCell = props => {
    const {
      record,
      property,
      where
    } = props;
    if (!record || !record.params || !property) return null;
    const key = record.params[property.name];
    const username = record.params.username || 'User';
    const [imageUrl, setImageUrl] = React.useState(null);
    const [loading, setLoading] = React.useState(true);
    const [hasError, setHasError] = React.useState(false);
    React.useEffect(() => {
      if (!key) {
        setLoading(false);
        return;
      }
      if (key.startsWith('http://') || key.startsWith('https://')) {
        setImageUrl(key);
        setLoading(false);
        return;
      }
      const fetchSignedUrl = async () => {
        try {
          const response = await fetch(`/api/admin/signed-url?key=${encodeURIComponent(key)}`);
          if (response.ok) {
            const data = await response.json();
            setImageUrl(data.url);
          } else {
            setHasError(true);
          }
        } catch (error) {
          console.error("Error fetching avatar URL:", error);
          setHasError(true);
        } finally {
          setLoading(false);
        }
      };
      fetchSignedUrl();
    }, [key]);
    const size = where === 'list' ? '32px' : '120px';
    if (loading) {
      return /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
        style: {
          width: size,
          height: size,
          borderRadius: '50%',
          backgroundColor: '#333'
        }
      });
    }
    const defaultAvatar = '/images/default-avatar.png';
    return /*#__PURE__*/React__default.default.createElement(designSystem.Box, null, /*#__PURE__*/React__default.default.createElement("img", {
      src: !imageUrl || hasError ? defaultAvatar : imageUrl,
      alt: username,
      style: {
        width: size,
        height: size,
        borderRadius: '50%',
        objectFit: 'cover',
        border: '2px solid #FFD700',
        backgroundColor: '#1a1a1a'
      },
      onError: e => {
        if (e.currentTarget.src !== defaultAvatar) {
          e.currentTarget.src = defaultAvatar;
        }
      }
    }));
  };

  const ImagePreview = props => {
    const {
      record,
      property,
      where
    } = props;
    if (!record || !record.params || !property) return null;
    const value = record.params[property.name];
    const [imageUrl, setImageUrl] = React.useState(null);
    const [loading, setLoading] = React.useState(true);
    React.useEffect(() => {
      if (!value) {
        setLoading(false);
        return;
      }
      if (value.startsWith('http://') || value.startsWith('https://')) {
        setImageUrl(value);
        setLoading(false);
        return;
      }
      const fetchSignedUrl = async () => {
        try {
          const response = await fetch(`/api/admin/signed-url?key=${encodeURIComponent(value)}`);
          if (response.ok) {
            const data = await response.json();
            setImageUrl(data.url);
          } else {
            console.error("Failed to fetch signed URL.");
          }
        } catch (error) {
          console.error("Network error fetching signed URL:", error);
        } finally {
          setLoading(false);
        }
      };
      fetchSignedUrl();
    }, [value]);
    if (loading) return /*#__PURE__*/React__default.default.createElement(designSystem.Box, {
      style: {
        color: '#FFD700',
        fontSize: '12px'
      }
    }, "Loading...");
    const isAvatar = property.name === 'profileImageKey' || property.name === 'cardAvatarUrl' || property.name === 'avatar';
    const defaultImage = isAvatar ? '/images/default-avatar.png' : '/images/default-app-icon.png';
    const displayUrl = imageUrl || defaultImage;
    const size = where === 'list' ? '40px' : '150px';
    const radius = isAvatar ? '50%' : '8px';
    return /*#__PURE__*/React__default.default.createElement(designSystem.Box, null, /*#__PURE__*/React__default.default.createElement("img", {
      src: displayUrl,
      alt: "Preview",
      style: {
        width: size,
        height: size,
        borderRadius: radius,
        objectFit: 'cover',
        backgroundColor: '#1a1a1a',
        border: '1px solid #333'
      },
      onError: e => {
        if (e.currentTarget.src !== defaultImage) {
          e.currentTarget.src = defaultImage;
        }
      }
    }));
  };

  AdminJS.UserComponents = {};
  AdminJS.env.NODE_ENV = "production";
  AdminJS.UserComponents.Dashboard = CustomDashboard;
  AdminJS.UserComponents.SidebarBranding = SidebarBranding;
  AdminJS.UserComponents.ActionRedirect = ActionRedirect;
  AdminJS.UserComponents.DownloadInspector = DownloadInspector;
  AdminJS.UserComponents.VariantBadge = VariantBadge;
  AdminJS.UserComponents.AvatarCell = AvatarCell;
  AdminJS.UserComponents.ImagePreview = ImagePreview;

})(React, AdminJS, AdminJSDesignSystem);
//# sourceMappingURL=data:application/json;charset=utf-8;base64,eyJ2ZXJzaW9uIjozLCJmaWxlIjoiYnVuZGxlLmpzIiwic291cmNlcyI6WyIuLi9jb21wb25lbnRzL2Rhc2hib2FyZC9DdXN0b21EYXNoYm9hcmQuanN4IiwiLi4vY29tcG9uZW50cy9kYXNoYm9hcmQvU2lkZWJhckJyYW5kaW5nLmpzeCIsIi4uL2NvbXBvbmVudHMvYWN0aW9ucy9BY3Rpb25SZWRpcmVjdC5qc3giLCIuLi9jb21wb25lbnRzL2FjdGlvbnMvRG93bmxvYWRJbnNwZWN0b3IuanN4IiwiLi4vY29tcG9uZW50cy9jZWxscy9WYXJpYW50QmFkZ2UuanN4IiwiLi4vY29tcG9uZW50cy9jZWxscy9BdmF0YXJDZWxsLmpzeCIsIi4uL2NvbXBvbmVudHMvY2VsbHMvSW1hZ2VQcmV2aWV3LmpzeCIsImVudHJ5LmpzIl0sInNvdXJjZXNDb250ZW50IjpbImltcG9ydCBSZWFjdCwgeyB1c2VTdGF0ZSwgdXNlRWZmZWN0IH0gZnJvbSAncmVhY3QnO1xuaW1wb3J0IHsgQXBpQ2xpZW50IH0gZnJvbSAnYWRtaW5qcyc7XG5pbXBvcnQgeyBCb3gsIEgyLCBINSwgVGV4dCwgSWNvbiwgQmFkZ2UgfSBmcm9tICdAYWRtaW5qcy9kZXNpZ24tc3lzdGVtJztcblxuY29uc3QgYXBpID0gbmV3IEFwaUNsaWVudCgpO1xuXG4vKiDilIDilIDilIAgY29sb3VyIHRva2VucyDilIDilIDilIAgKi9cbmNvbnN0IEMgPSB7XG4gIGJnOiAnIzBhMGEwYScsIHN1cmZhY2U6ICcjMTMxMzEzJywgc3VyZmFjZUFsdDogJyMxYTFhMWEnLFxuICBib3JkZXI6ICcjMmEyYTJhJywgYm9yZGVySG92ZXI6ICcjM2EzYTNhJyxcbiAgZ29sZDogJyNGRkQ3MDAnLCBnb2xkRGltOiAncmdiYSgyNTUsMjE1LDAsMC4xNSknLCBnb2xkR2xvdzogJ3JnYmEoMjU1LDIxNSwwLDAuMzUpJyxcbiAgYmx1ZTogJyMyMTk2RjMnLCBncmVlbjogJyM0M2EwNDcnLCBwdXJwbGU6ICcjOUMyN0IwJywgcmVkOiAnI2U1MzkzNScsIG9yYW5nZTogJyNGRjk4MDAnLFxuICB0ZXh0OiAnI2ZmZmZmZicsIHRleHRNdXRlZDogJyNlMmU4ZjAnLCB0ZXh0RGltOiAnI2NiZDVlMScsXG59O1xuXG4vKiDilIDilIDilIAgcGxhdGZvcm0gY2hhcnQgY29sb3VycyDilIDilIDilIAgKi9cbmNvbnN0IFBMQVRGT1JNX0NPTE9SUyA9IFsnI0E0QzYzOScsICcjMDA3OEQ2JywgJyMyMTc1OUInLCAnI0ZGOTgwMCcsICcjOUMyN0IwJywgJyNlNTM5MzUnLCAnIzQzYTA0NycsICcjRkZENzAwJ107XG5cbi8qIOKUgOKUgOKUgCByZXVzYWJsZSBjYXJkIHN0eWxlIOKUgOKUgOKUgCAqL1xuY29uc3QgY2FyZFN0eWxlID0gKGFjY2VudENvbG9yKSA9PiAoe1xuICBiYWNrZ3JvdW5kQ29sb3I6IEMuc3VyZmFjZSxcbiAgYm9yZGVyUmFkaXVzOiAnMTZweCcsXG4gIGJvcmRlcjogYDFweCBzb2xpZCAke0MuYm9yZGVyfWAsXG4gIGJvcmRlckxlZnQ6IGFjY2VudENvbG9yID8gYDRweCBzb2xpZCAke2FjY2VudENvbG9yfWAgOiBgMXB4IHNvbGlkICR7Qy5ib3JkZXJ9YCxcbiAgcGFkZGluZzogJ2NsYW1wKDE2cHgsIDIuNXZ3LCAyNHB4KScsXG4gIHRyYW5zaXRpb246ICdhbGwgMC4yNXMgZWFzZScsXG4gIGN1cnNvcjogJ2RlZmF1bHQnLFxuICBib3hTaXppbmc6ICdib3JkZXItYm94Jyxcbn0pO1xuXG4vKiDilIDilIDilIAgSW5saW5lIFNWRyBBcmVhIENoYXJ0IOKUgOKUgOKUgCAqL1xuY29uc3QgQXJlYUNoYXJ0ID0gKHsgZGF0YSwgd2lkdGggPSA1MDAsIGhlaWdodCA9IDE3MCwgY29sb3IgPSBDLmdvbGQgfSkgPT4ge1xuICBpZiAoIWRhdGEgfHwgZGF0YS5sZW5ndGggPT09IDApIHJldHVybiBudWxsO1xuICBjb25zdCBtYXhWYWwgPSBNYXRoLm1heCguLi5kYXRhLm1hcChkID0+IGQudmFsdWUpLCAxKTtcbiAgY29uc3QgcGFkWCA9IDM1O1xuICBjb25zdCBwYWRZID0gMTY7XG4gIGNvbnN0IGNoYXJ0VyA9IHdpZHRoIC0gcGFkWCAqIDI7XG4gIGNvbnN0IGNoYXJ0SCA9IGhlaWdodCAtIHBhZFkgKiAyO1xuXG4gIGNvbnN0IHBvaW50cyA9IGRhdGEubWFwKChkLCBpKSA9PiAoe1xuICAgIHg6IHBhZFggKyAoaSAvIE1hdGgubWF4KGRhdGEubGVuZ3RoIC0gMSwgMSkpICogY2hhcnRXLFxuICAgIHk6IHBhZFkgKyBjaGFydEggLSAoZC52YWx1ZSAvIG1heFZhbCkgKiBjaGFydEgsXG4gIH0pKTtcblxuICBjb25zdCBsaW5lUGF0aCA9IHBvaW50cy5tYXAoKHAsIGkpID0+IGAke2kgPT09IDAgPyAnTScgOiAnTCd9JHtwLnh9LCR7cC55fWApLmpvaW4oJyAnKTtcbiAgY29uc3QgYXJlYVBhdGggPSBgJHtsaW5lUGF0aH0gTCR7cG9pbnRzW3BvaW50cy5sZW5ndGggLSAxXS54fSwke3BhZFkgKyBjaGFydEh9IEwke3BvaW50c1swXS54fSwke3BhZFkgKyBjaGFydEh9IFpgO1xuXG4gIC8vIEdyaWQgbGluZXNcbiAgY29uc3QgZ3JpZExpbmVzID0gWzAsIDAuMjUsIDAuNSwgMC43NSwgMV0ubWFwKHBjdCA9PiB7XG4gICAgY29uc3QgeSA9IHBhZFkgKyBjaGFydEggLSBwY3QgKiBjaGFydEg7XG4gICAgY29uc3QgbGFiZWwgPSBNYXRoLnJvdW5kKHBjdCAqIG1heFZhbCk7XG4gICAgcmV0dXJuIHsgeSwgbGFiZWwgfTtcbiAgfSk7XG5cbiAgY29uc3Qgc3RlcCA9IGRhdGEubGVuZ3RoID4gOCA/IE1hdGguY2VpbChkYXRhLmxlbmd0aCAvIDUpIDogMTtcblxuICByZXR1cm4gKFxuICAgIDxkaXYgc3R5bGU9e3sgd2lkdGg6ICcxMDAlJywgb3ZlcmZsb3c6ICdoaWRkZW4nIH19PlxuICAgICAgPHN2ZyB3aWR0aD1cIjEwMCVcIiBoZWlnaHQ9e2hlaWdodH0gdmlld0JveD17YDAgMCAke3dpZHRofSAke2hlaWdodH1gfSBwcmVzZXJ2ZUFzcGVjdFJhdGlvPVwibm9uZVwiIHN0eWxlPXt7IGRpc3BsYXk6ICdibG9jaycsIG1heFdpZHRoOiAnMTAwJScgfX0+XG4gICAgICAgIDxkZWZzPlxuICAgICAgICAgIDxsaW5lYXJHcmFkaWVudCBpZD1cImFyZWFGaWxsXCIgeDE9XCIwXCIgeTE9XCIwXCIgeDI9XCIwXCIgeTI9XCIxXCI+XG4gICAgICAgICAgICA8c3RvcCBvZmZzZXQ9XCIwJVwiIHN0b3BDb2xvcj17Y29sb3J9IHN0b3BPcGFjaXR5PVwiMC4zNVwiIC8+XG4gICAgICAgICAgICA8c3RvcCBvZmZzZXQ9XCIxMDAlXCIgc3RvcENvbG9yPXtjb2xvcn0gc3RvcE9wYWNpdHk9XCIwLjAyXCIgLz5cbiAgICAgICAgICA8L2xpbmVhckdyYWRpZW50PlxuICAgICAgICA8L2RlZnM+XG4gICAgICAgIHsvKiBHcmlkICovfVxuICAgICAgICB7Z3JpZExpbmVzLm1hcCgoZywgaSkgPT4gKFxuICAgICAgICAgIDxnIGtleT17aX0+XG4gICAgICAgICAgICA8bGluZSB4MT17cGFkWH0geTE9e2cueX0geDI9e3dpZHRoIC0gcGFkWH0geTI9e2cueX0gc3Ryb2tlPXtDLmJvcmRlcn0gc3Ryb2tlV2lkdGg9XCIxXCIgc3Ryb2tlRGFzaGFycmF5PVwiMyAzXCIgLz5cbiAgICAgICAgICAgIDx0ZXh0IHg9e3BhZFggLSA2fSB5PXtnLnkgKyA0fSBmaWxsPVwiIzk0YTNiOFwiIGZvbnRTaXplPVwiOVwiIGZvbnRGYW1pbHk9XCInUG9wcGlucycsIHNhbnMtc2VyaWZcIiB0ZXh0QW5jaG9yPVwiZW5kXCI+e2cubGFiZWx9PC90ZXh0PlxuICAgICAgICAgIDwvZz5cbiAgICAgICAgKSl9XG4gICAgICAgIHsvKiBBcmVhIGZpbGwgKi99XG4gICAgICAgIDxwYXRoIGQ9e2FyZWFQYXRofSBmaWxsPVwidXJsKCNhcmVhRmlsbClcIiAvPlxuICAgICAgICB7LyogTGluZSAqL31cbiAgICAgICAgPHBhdGggZD17bGluZVBhdGh9IGZpbGw9XCJub25lXCIgc3Ryb2tlPXtjb2xvcn0gc3Ryb2tlV2lkdGg9XCIyLjVcIiBzdHJva2VMaW5lam9pbj1cInJvdW5kXCIgc3Ryb2tlTGluZWNhcD1cInJvdW5kXCIgLz5cbiAgICAgICAgey8qIERvdHMgKyBsYWJlbHMgKi99XG4gICAgICAgIHtwb2ludHMubWFwKChwLCBpKSA9PiB7XG4gICAgICAgICAgY29uc3Qgc2hvd0xhYmVsID0gKGkgPT09IDAgfHwgaSA9PT0gZGF0YS5sZW5ndGggLSAxIHx8IGkgJSBzdGVwID09PSAwKTtcbiAgICAgICAgICByZXR1cm4gKFxuICAgICAgICAgICAgPGcga2V5PXtpfT5cbiAgICAgICAgICAgICAgPGNpcmNsZSBjeD17cC54fSBjeT17cC55fSByPVwiM1wiIGZpbGw9e0MuYmd9IHN0cm9rZT17Y29sb3J9IHN0cm9rZVdpZHRoPVwiMlwiIC8+XG4gICAgICAgICAgICAgIHtzaG93TGFiZWwgJiYgKFxuICAgICAgICAgICAgICAgIDx0ZXh0IHg9e3AueH0geT17cGFkWSArIGNoYXJ0SCArIDE0fSBmaWxsPVwiI2NiZDVlMVwiIGZvbnRTaXplPVwiOVwiIGZvbnRGYW1pbHk9XCInUG9wcGlucycsIHNhbnMtc2VyaWZcIiB0ZXh0QW5jaG9yPVwibWlkZGxlXCI+e2RhdGFbaV0ubGFiZWx9PC90ZXh0PlxuICAgICAgICAgICAgICApfVxuICAgICAgICAgICAgPC9nPlxuICAgICAgICAgICk7XG4gICAgICAgIH0pfVxuICAgICAgPC9zdmc+XG4gICAgPC9kaXY+XG4gICk7XG59O1xuXG4vKiDilIDilIDilIAgSW5saW5lIFNWRyBEb251dCBDaGFydCDilIDilIDilIAgKi9cbmNvbnN0IERvbnV0Q2hhcnQgPSAoeyBkYXRhLCBzaXplID0gMjAwIH0pID0+IHtcbiAgaWYgKCFkYXRhIHx8IGRhdGEubGVuZ3RoID09PSAwKSByZXR1cm4gbnVsbDtcbiAgY29uc3QgdG90YWwgPSBkYXRhLnJlZHVjZSgocywgZCkgPT4gcyArIGQudmFsdWUsIDApO1xuICBpZiAodG90YWwgPT09IDApIHJldHVybiBudWxsO1xuICBjb25zdCBjeCA9IHNpemUgLyAyO1xuICBjb25zdCBjeSA9IHNpemUgLyAyO1xuICBjb25zdCBvdXRlclIgPSBzaXplIC8gMiAtIDEwO1xuICBjb25zdCBpbm5lclIgPSBvdXRlclIgKiAwLjY7XG4gIGxldCBjdW1BbmdsZSA9IC1NYXRoLlBJIC8gMjtcblxuICBjb25zdCBzbGljZXMgPSBkYXRhLm1hcCgoZCwgaSkgPT4ge1xuICAgIGNvbnN0IGFuZ2xlID0gKGQudmFsdWUgLyB0b3RhbCkgKiBNYXRoLlBJICogMjtcbiAgICBjb25zdCBzdGFydEFuZ2xlID0gY3VtQW5nbGU7XG4gICAgY3VtQW5nbGUgKz0gYW5nbGU7XG4gICAgY29uc3QgZW5kQW5nbGUgPSBjdW1BbmdsZTtcblxuICAgIGNvbnN0IHgxID0gY3ggKyBvdXRlclIgKiBNYXRoLmNvcyhzdGFydEFuZ2xlKTtcbiAgICBjb25zdCB5MSA9IGN5ICsgb3V0ZXJSICogTWF0aC5zaW4oc3RhcnRBbmdsZSk7XG4gICAgY29uc3QgeDIgPSBjeCArIG91dGVyUiAqIE1hdGguY29zKGVuZEFuZ2xlKTtcbiAgICBjb25zdCB5MiA9IGN5ICsgb3V0ZXJSICogTWF0aC5zaW4oZW5kQW5nbGUpO1xuICAgIGNvbnN0IGl4MSA9IGN4ICsgaW5uZXJSICogTWF0aC5jb3MoZW5kQW5nbGUpO1xuICAgIGNvbnN0IGl5MSA9IGN5ICsgaW5uZXJSICogTWF0aC5zaW4oZW5kQW5nbGUpO1xuICAgIGNvbnN0IGl4MiA9IGN4ICsgaW5uZXJSICogTWF0aC5jb3Moc3RhcnRBbmdsZSk7XG4gICAgY29uc3QgaXkyID0gY3kgKyBpbm5lclIgKiBNYXRoLnNpbihzdGFydEFuZ2xlKTtcbiAgICBjb25zdCBsYXJnZUFyYyA9IGFuZ2xlID4gTWF0aC5QSSA/IDEgOiAwO1xuICAgIGNvbnN0IGNvbG9yID0gUExBVEZPUk1fQ09MT1JTW2kgJSBQTEFURk9STV9DT0xPUlMubGVuZ3RoXTtcblxuICAgIGNvbnN0IHBhdGggPSBgTSR7eDF9LCR7eTF9IEEke291dGVyUn0sJHtvdXRlclJ9IDAgJHtsYXJnZUFyY30gMSAke3gyfSwke3kyfSBMJHtpeDF9LCR7aXkxfSBBJHtpbm5lclJ9LCR7aW5uZXJSfSAwICR7bGFyZ2VBcmN9IDAgJHtpeDJ9LCR7aXkyfSBaYDtcbiAgICByZXR1cm4geyBwYXRoLCBjb2xvciwgbmFtZTogZC5uYW1lLCB2YWx1ZTogZC52YWx1ZSwgcGN0OiBNYXRoLnJvdW5kKChkLnZhbHVlIC8gdG90YWwpICogMTAwKSB9O1xuICB9KTtcblxuICByZXR1cm4gKFxuICAgIDxkaXYgc3R5bGU9e3sgZGlzcGxheTogJ2ZsZXgnLCBhbGlnbkl0ZW1zOiAnY2VudGVyJywgZ2FwOiAnMjRweCcsIGZsZXhXcmFwOiAnd3JhcCcsIGp1c3RpZnlDb250ZW50OiAnY2VudGVyJyB9fT5cbiAgICAgIDxzdmcgd2lkdGg9e3NpemV9IGhlaWdodD17c2l6ZX0gdmlld0JveD17YDAgMCAke3NpemV9ICR7c2l6ZX1gfT5cbiAgICAgICAge3NsaWNlcy5tYXAoKHMsIGkpID0+IChcbiAgICAgICAgICA8cGF0aCBrZXk9e2l9IGQ9e3MucGF0aH0gZmlsbD17cy5jb2xvcn0gc3Ryb2tlPXtDLmJnfSBzdHJva2VXaWR0aD1cIjJcIj5cbiAgICAgICAgICAgIDx0aXRsZT57cy5uYW1lfToge3MudmFsdWV9ICh7cy5wY3R9JSk8L3RpdGxlPlxuICAgICAgICAgIDwvcGF0aD5cbiAgICAgICAgKSl9XG4gICAgICAgIDx0ZXh0IHg9e2N4fSB5PXtjeSAtIDZ9IGZpbGw9e0MudGV4dH0gZm9udFNpemU9XCIyMlwiIGZvbnRXZWlnaHQ9XCJib2xkXCIgdGV4dEFuY2hvcj1cIm1pZGRsZVwiPnt0b3RhbH08L3RleHQ+XG4gICAgICAgIDx0ZXh0IHg9e2N4fSB5PXtjeSArIDE0fSBmaWxsPXtDLnRleHRNdXRlZH0gZm9udFNpemU9XCIxMFwiIHRleHRBbmNob3I9XCJtaWRkbGVcIj5UT1RBTDwvdGV4dD5cbiAgICAgIDwvc3ZnPlxuICAgICAgPGRpdiBzdHlsZT17eyBkaXNwbGF5OiAnZmxleCcsIGZsZXhEaXJlY3Rpb246ICdjb2x1bW4nLCBnYXA6ICc2cHgnIH19PlxuICAgICAgICB7c2xpY2VzLm1hcCgocywgaSkgPT4gKFxuICAgICAgICAgIDxkaXYga2V5PXtpfSBzdHlsZT17eyBkaXNwbGF5OiAnZmxleCcsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBnYXA6ICc4cHgnLCBmb250U2l6ZTogJzEycHgnIH19PlxuICAgICAgICAgICAgPHNwYW4gc3R5bGU9e3sgd2lkdGg6IDEyLCBoZWlnaHQ6IDEyLCBib3JkZXJSYWRpdXM6ICczcHgnLCBiYWNrZ3JvdW5kQ29sb3I6IHMuY29sb3IsIGRpc3BsYXk6ICdpbmxpbmUtYmxvY2snLCBmbGV4U2hyaW5rOiAwIH19IC8+XG4gICAgICAgICAgICA8c3BhbiBzdHlsZT17eyBjb2xvcjogQy50ZXh0IH19PntzLm5hbWV9PC9zcGFuPlxuICAgICAgICAgICAgPHNwYW4gc3R5bGU9e3sgY29sb3I6IEMudGV4dERpbSwgbWFyZ2luTGVmdDogJ2F1dG8nIH19PntzLnZhbHVlfSAoe3MucGN0fSUpPC9zcGFuPlxuICAgICAgICAgIDwvZGl2PlxuICAgICAgICApKX1cbiAgICAgIDwvZGl2PlxuICAgIDwvZGl2PlxuICApO1xufTtcblxuLyog4pSA4pSA4pSAIFN0YXQgQ2FyZCDilIDilIDilIAgKi9cbmNvbnN0IFN0YXRDYXJkID0gKHsgaWNvbiwgbGFiZWwsIHZhbHVlLCBkZWx0YSwgZGVsdGFMYWJlbCwgYWNjZW50Q29sb3IgfSkgPT4gKFxuICA8Qm94IHN0eWxlPXt7IC4uLmNhcmRTdHlsZShhY2NlbnRDb2xvciksIGZsZXg6ICcxJywgbWluV2lkdGg6ICcyMjBweCcgfX1cbiAgICBvbk1vdXNlRW50ZXI9e2UgPT4geyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuYm9yZGVyQ29sb3IgPSBhY2NlbnRDb2xvciB8fCBDLmJvcmRlckhvdmVyOyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUudHJhbnNmb3JtID0gJ3RyYW5zbGF0ZVkoLTJweCknOyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuYm94U2hhZG93ID0gYDAgOHB4IDI0cHggcmdiYSgwLDAsMCwwLjQpYDsgfX1cbiAgICBvbk1vdXNlTGVhdmU9e2UgPT4geyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuYm9yZGVyQ29sb3IgPSBDLmJvcmRlcjsgZS5jdXJyZW50VGFyZ2V0LnN0eWxlLmJvcmRlckxlZnRDb2xvciA9IGFjY2VudENvbG9yOyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUudHJhbnNmb3JtID0gJ3RyYW5zbGF0ZVkoMCknOyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuYm94U2hhZG93ID0gJ25vbmUnOyB9fVxuICA+XG4gICAgPGRpdiBzdHlsZT17eyBkaXNwbGF5OiAnZmxleCcsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBnYXA6ICc4cHgnLCBtYXJnaW5Cb3R0b206ICcxNHB4JyB9fT5cbiAgICAgIDxJY29uIGljb249e2ljb259IGNvbG9yPXthY2NlbnRDb2xvcn0gLz5cbiAgICAgIDxUZXh0IHN0eWxlPXt7IGNvbG9yOiBDLnRleHRNdXRlZCwgZm9udFNpemU6ICcxMXB4JywgZm9udFdlaWdodDogNzAwLCB0ZXh0VHJhbnNmb3JtOiAndXBwZXJjYXNlJywgbGV0dGVyU3BhY2luZzogJzAuMDhlbScgfX0+e2xhYmVsfTwvVGV4dD5cbiAgICA8L2Rpdj5cbiAgICA8SDIgc3R5bGU9e3sgY29sb3I6IEMudGV4dCwgbWFyZ2luOiAnMCAwIDhweCAwJywgZm9udFNpemU6ICcyLjJyZW0nIH19Pnt2YWx1ZX08L0gyPlxuICAgIHtkZWx0YSAhPT0gdW5kZWZpbmVkICYmIChcbiAgICAgIDxkaXYgc3R5bGU9e3sgZGlzcGxheTogJ2ZsZXgnLCBhbGlnbkl0ZW1zOiAnY2VudGVyJywgZ2FwOiAnNnB4JyB9fT5cbiAgICAgICAgPEljb24gaWNvbj1cIkFycm93VXBcIiBzaXplPXsxNH0gY29sb3I9e0MuZ3JlZW59IC8+XG4gICAgICAgIDxUZXh0IHN0eWxlPXt7IGNvbG9yOiBDLmdyZWVuLCBmb250U2l6ZTogJzEzcHgnLCBmb250V2VpZ2h0OiA2MDAgfX0+K3tkZWx0YX0ge2RlbHRhTGFiZWwgfHwgJ3RoaXMgbW9udGgnfTwvVGV4dD5cbiAgICAgIDwvZGl2PlxuICAgICl9XG4gIDwvQm94PlxuKTtcblxuLyog4pSA4pSA4pSAIEFjdGlvbiBCYWRnZSBDYXJkIOKUgOKUgOKUgCAqL1xuY29uc3QgQWN0aW9uQ2FyZCA9ICh7IGljb24sIGxhYmVsLCBjb3VudCwgYWNjZW50Q29sb3IsIHJlc291cmNlSWQgfSkgPT4gKFxuICA8YSBocmVmPXtgL2FkbWluL3Jlc291cmNlcy8ke3Jlc291cmNlSWR9YH0gc3R5bGU9e3sgdGV4dERlY29yYXRpb246ICdub25lJywgZmxleDogJzEnLCBtaW5XaWR0aDogJzE4MHB4JyB9fT5cbiAgICA8Qm94IHN0eWxlPXt7IC4uLmNhcmRTdHlsZShhY2NlbnRDb2xvciksIGRpc3BsYXk6ICdmbGV4JywgYWxpZ25JdGVtczogJ2NlbnRlcicsIGdhcDogJzE2cHgnIH19XG4gICAgICBvbk1vdXNlRW50ZXI9e2UgPT4geyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuYm9yZGVyQ29sb3IgPSBhY2NlbnRDb2xvcjsgZS5jdXJyZW50VGFyZ2V0LnN0eWxlLnRyYW5zZm9ybSA9ICd0cmFuc2xhdGVZKC0ycHgpJzsgZS5jdXJyZW50VGFyZ2V0LnN0eWxlLmJveFNoYWRvdyA9IGAwIDZweCAyMHB4IHJnYmEoMCwwLDAsMC4zKWA7IH19XG4gICAgICBvbk1vdXNlTGVhdmU9e2UgPT4geyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuYm9yZGVyQ29sb3IgPSBDLmJvcmRlcjsgZS5jdXJyZW50VGFyZ2V0LnN0eWxlLmJvcmRlckxlZnRDb2xvciA9IGFjY2VudENvbG9yOyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUudHJhbnNmb3JtID0gJ3RyYW5zbGF0ZVkoMCknOyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuYm94U2hhZG93ID0gJ25vbmUnOyB9fVxuICAgID5cbiAgICAgIDxkaXYgc3R5bGU9e3sgd2lkdGg6IDQ0LCBoZWlnaHQ6IDQ0LCBib3JkZXJSYWRpdXM6ICcxMnB4JywgYmFja2dyb3VuZENvbG9yOiBgJHthY2NlbnRDb2xvcn0xNWAsIGRpc3BsYXk6ICdmbGV4JywgYWxpZ25JdGVtczogJ2NlbnRlcicsIGp1c3RpZnlDb250ZW50OiAnY2VudGVyJywgZmxleFNocmluazogMCB9fT5cbiAgICAgICAgPEljb24gaWNvbj17aWNvbn0gc2l6ZT17MjJ9IGNvbG9yPXthY2NlbnRDb2xvcn0gLz5cbiAgICAgIDwvZGl2PlxuICAgICAgPGRpdj5cbiAgICAgICAgPFRleHQgc3R5bGU9e3sgY29sb3I6IEMudGV4dE11dGVkLCBmb250U2l6ZTogJzExcHgnLCBmb250V2VpZ2h0OiA2MDAsIHRleHRUcmFuc2Zvcm06ICd1cHBlcmNhc2UnLCBsZXR0ZXJTcGFjaW5nOiAnMC4wNmVtJyB9fT57bGFiZWx9PC9UZXh0PlxuICAgICAgICA8SDUgc3R5bGU9e3sgY29sb3I6IGNvdW50ID4gMCA/IGFjY2VudENvbG9yIDogQy50ZXh0RGltLCBtYXJnaW46ICc0cHggMCAwIDAnIH19Pntjb3VudH08L0g1PlxuICAgICAgPC9kaXY+XG4gICAgICA8SWNvbiBpY29uPVwiQ2hldnJvblJpZ2h0XCIgY29sb3I9e0MudGV4dERpbX0gc3R5bGU9e3sgbWFyZ2luTGVmdDogJ2F1dG8nIH19IC8+XG4gICAgPC9Cb3g+XG4gIDwvYT5cbik7XG5cbi8qIOKUgOKUgOKUgCBGb3JtYXQgZGF0ZSBuaWNlbHkg4pSA4pSA4pSAICovXG5jb25zdCBmbXREYXRlID0gKGQpID0+IHtcbiAgaWYgKCFkKSByZXR1cm4gJ+KAlCc7XG4gIGNvbnN0IGR0ID0gbmV3IERhdGUoZCk7XG4gIHJldHVybiBkdC50b0xvY2FsZURhdGVTdHJpbmcoJ2VuLVVTJywgeyBtb250aDogJ3Nob3J0JywgZGF5OiAnbnVtZXJpYycsIHllYXI6ICdudW1lcmljJyB9KTtcbn07XG5cbi8qIOKUgOKUgOKUgCBTdGF0dXMgYmFkZ2UgY29sb3Ig4pSA4pSA4pSAICovXG5jb25zdCBzdGF0dXNDb2xvciA9IChzKSA9PiB7XG4gIGlmICghcykgcmV0dXJuIEMudGV4dERpbTtcbiAgY29uc3QgbG93ZXIgPSBzLnRvTG93ZXJDYXNlKCk7XG4gIGlmIChsb3dlciA9PT0gJ2FwcHJvdmVkJyB8fCBsb3dlciA9PT0gJ2FjdGl2ZScpIHJldHVybiBDLmdyZWVuO1xuICBpZiAobG93ZXIgPT09ICdwZW5kaW5nJykgcmV0dXJuIEMub3JhbmdlO1xuICBpZiAobG93ZXIgPT09ICdyZWplY3RlZCcpIHJldHVybiBDLnJlZDtcbiAgcmV0dXJuIEMudGV4dE11dGVkO1xufTtcblxuLyogPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09XG4gICBNQUlOIERBU0hCT0FSRCBDT01QT05FTlRcbiAgID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PSAqL1xuY29uc3QgQ3VzdG9tRGFzaGJvYXJkID0gKCkgPT4ge1xuICBjb25zdCBbZGF0YSwgc2V0RGF0YV0gPSB1c2VTdGF0ZShudWxsKTtcbiAgY29uc3QgW2xvYWRpbmcsIHNldExvYWRpbmddID0gdXNlU3RhdGUodHJ1ZSk7XG4gIGNvbnN0IFtlcnJvciwgc2V0RXJyb3JdID0gdXNlU3RhdGUobnVsbCk7XG5cbiAgdXNlRWZmZWN0KCgpID0+IHtcbiAgICBhcGkuZ2V0RGFzaGJvYXJkKClcbiAgICAgIC50aGVuKChyZXNwb25zZSkgPT4ge1xuICAgICAgICBzZXREYXRhKHJlc3BvbnNlLmRhdGEgfHwge30pO1xuICAgICAgICBzZXRMb2FkaW5nKGZhbHNlKTtcbiAgICAgIH0pXG4gICAgICAuY2F0Y2goKGZldGNoRXJyb3IpID0+IHtcbiAgICAgICAgY29uc29sZS5lcnJvcignRGFzaGJvYXJkIGZldGNoIGVycm9yOicsIGZldGNoRXJyb3IpO1xuICAgICAgICBzZXRFcnJvcignRmFpbGVkIHRvIGxvYWQgZGFzaGJvYXJkIGRhdGEuJyk7XG4gICAgICAgIHNldExvYWRpbmcoZmFsc2UpO1xuICAgICAgfSk7XG4gIH0sIFtdKTtcblxuICBpZiAobG9hZGluZykge1xuICAgIHJldHVybiAoXG4gICAgICA8ZGl2IHN0eWxlPXt7IG1pbkhlaWdodDogJzEwMHZoJywgYmFja2dyb3VuZENvbG9yOiBDLmJnLCBkaXNwbGF5OiAnZmxleCcsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBqdXN0aWZ5Q29udGVudDogJ2NlbnRlcicgfX0+XG4gICAgICAgIDxkaXYgc3R5bGU9e3sgdGV4dEFsaWduOiAnY2VudGVyJyB9fT5cbiAgICAgICAgICA8ZGl2IHN0eWxlPXt7IHdpZHRoOiA0MCwgaGVpZ2h0OiA0MCwgYm9yZGVyOiBgM3B4IHNvbGlkICR7Qy5ib3JkZXJ9YCwgYm9yZGVyVG9wQ29sb3I6IEMuZ29sZCwgYm9yZGVyUmFkaXVzOiAnNTAlJywgYW5pbWF0aW9uOiAnc3BpbiAxcyBsaW5lYXIgaW5maW5pdGUnLCBtYXJnaW46ICcwIGF1dG8gMTZweCcgfX0gLz5cbiAgICAgICAgICA8VGV4dCBzdHlsZT17eyBjb2xvcjogQy50ZXh0TXV0ZWQgfX0+TG9hZGluZyBkYXNoYm9hcmQuLi48L1RleHQ+XG4gICAgICAgICAgPHN0eWxlPntgQGtleWZyYW1lcyBzcGluIHsgdG8geyB0cmFuc2Zvcm06IHJvdGF0ZSgzNjBkZWcpOyB9IH1gfTwvc3R5bGU+XG4gICAgICAgIDwvZGl2PlxuICAgICAgPC9kaXY+XG4gICAgKTtcbiAgfVxuXG4gIGlmIChlcnJvcikge1xuICAgIHJldHVybiAoXG4gICAgICA8ZGl2IHN0eWxlPXt7IG1pbkhlaWdodDogJzEwMHZoJywgYmFja2dyb3VuZENvbG9yOiBDLmJnLCBkaXNwbGF5OiAnZmxleCcsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBqdXN0aWZ5Q29udGVudDogJ2NlbnRlcicgfX0+XG4gICAgICAgIDxCb3ggc3R5bGU9e3sgLi4uY2FyZFN0eWxlKEMucmVkKSwgbWF4V2lkdGg6IDQwMCwgdGV4dEFsaWduOiAnY2VudGVyJyB9fT5cbiAgICAgICAgICA8SWNvbiBpY29uPVwiQWxlcnRUcmlhbmdsZVwiIHNpemU9ezMyfSBjb2xvcj17Qy5yZWR9IC8+XG4gICAgICAgICAgPEg1IHN0eWxlPXt7IGNvbG9yOiBDLnJlZCwgbWFyZ2luOiAnMTZweCAwIDhweCcgfX0+e2Vycm9yfTwvSDU+XG4gICAgICAgICAgPFRleHQgc3R5bGU9e3sgY29sb3I6IEMudGV4dE11dGVkIH19PkNoZWNrIHRoZSBzZXJ2ZXIgbG9ncyBmb3IgZGV0YWlscy48L1RleHQ+XG4gICAgICAgIDwvQm94PlxuICAgICAgPC9kaXY+XG4gICAgKTtcbiAgfVxuXG4gIGNvbnN0IHN0YXRzID0gZGF0YT8uc3RhdHMgfHwge307XG4gIGNvbnN0IGFjdGlvblJlcXVpcmVkID0gZGF0YT8uYWN0aW9uUmVxdWlyZWQgfHwge307XG4gIGNvbnN0IG1vZHNCeVBsYXRmb3JtID0gZGF0YT8ubW9kc0J5UGxhdGZvcm0gfHwgW107XG4gIGNvbnN0IHVzZXJHcm93dGhEYXRhID0gZGF0YT8udXNlckdyb3d0aERhdGEgfHwgW107XG4gIGNvbnN0IHJlY2VudFVzZXJzID0gZGF0YT8ucmVjZW50VXNlcnMgfHwgW107XG4gIGNvbnN0IHJlY2VudE1vZHMgPSBkYXRhPy5yZWNlbnRNb2RzIHx8IFtdO1xuXG4gIC8vIFByZXBhcmUgY2hhcnQgZGF0YVxuICBjb25zdCBncm93dGhDaGFydERhdGEgPSB1c2VyR3Jvd3RoRGF0YS5tYXAoZCA9PiAoeyBsYWJlbDogZC5kYXRlLCB2YWx1ZTogZC51c2VycyB9KSk7XG5cbiAgY29uc3Qgbm93ID0gbmV3IERhdGUoKTtcbiAgY29uc3QgZ3JlZXRpbmcgPSBub3cuZ2V0SG91cnMoKSA8IDEyID8gJ0dvb2QgbW9ybmluZycgOiBub3cuZ2V0SG91cnMoKSA8IDE4ID8gJ0dvb2QgYWZ0ZXJub29uJyA6ICdHb29kIGV2ZW5pbmcnO1xuXG4gIHJldHVybiAoXG4gICAgPGRpdiBzdHlsZT17eyBiYWNrZ3JvdW5kQ29sb3I6IEMuYmcsIG1pbkhlaWdodDogJzEwMHZoJywgcGFkZGluZzogJ2NsYW1wKDE2cHgsIDN2dywgMzJweCkgY2xhbXAoMTRweCwgM3Z3LCAzNnB4KScsIGZvbnRGYW1pbHk6IFwiJ1BvcHBpbnMnLCBzYW5zLXNlcmlmXCIgfX0+XG4gICAgICBcbiAgICAgIHsvKiDilZDilZDilZAgSEVBREVSIOKVkOKVkOKVkCAqL31cbiAgICAgIDxkaXYgc3R5bGU9e3sgZGlzcGxheTogJ2ZsZXgnLCBmbGV4V3JhcDogJ3dyYXAnLCBqdXN0aWZ5Q29udGVudDogJ3NwYWNlLWJldHdlZW4nLCBhbGlnbkl0ZW1zOiAnY2VudGVyJywgZ2FwOiAnMTZweCcsIHBhZGRpbmdCb3R0b206ICcyNHB4JywgYm9yZGVyQm90dG9tOiBgMXB4IHNvbGlkICR7Qy5ib3JkZXJ9YCwgbWFyZ2luQm90dG9tOiAnMjhweCcgfX0+XG4gICAgICAgIDxkaXY+XG4gICAgICAgICAgPGEgaHJlZj1cIi9hZG1pblwiIHN0eWxlPXt7IHRleHREZWNvcmF0aW9uOiAnbm9uZScsIGRpc3BsYXk6ICdpbmxpbmUtZmxleCcsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBjdXJzb3I6ICdwb2ludGVyJyB9fT5cbiAgICAgICAgICAgIDxkaXYgc3R5bGU9e3sgZGlzcGxheTogJ2ZsZXgnLCBhbGlnbkl0ZW1zOiAnY2VudGVyJywgZmxleFdyYXA6ICd3cmFwJywgZ2FwOiAnMTBweCcgfX0+XG4gICAgICAgICAgICAgIDxIMiBzdHlsZT17eyBtYXJnaW46IDAsIGRpc3BsYXk6ICdpbmxpbmUtZmxleCcsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBnYXA6ICc4cHgnLCBmb250RmFtaWx5OiBcIidQb3BwaW5zJywgc2Fucy1zZXJpZlwiIH19PlxuICAgICAgICAgICAgICAgIDxzcGFuIHN0eWxlPXt7IGNvbG9yOiBDLmdvbGQsIHRleHRTaGFkb3c6IGAwIDAgMjBweCAke0MuZ29sZEdsb3d9YCwgZm9udFdlaWdodDogODAwIH19PkdQTDwvc3Bhbj5cbiAgICAgICAgICAgICAgICA8c3BhbiBzdHlsZT17eyBjb2xvcjogJyNmZmZmZmYnLCB0ZXh0U2hhZG93OiAnMCAwIDE1cHggcmdiYSgyNTUsIDI1NSwgMjU1LCAwLjQpJywgZm9udFdlaWdodDogNzAwIH19Pk1vZHM8L3NwYW4+XG4gICAgICAgICAgICAgIDwvSDI+XG4gICAgICAgICAgICAgIDxzcGFuIHN0eWxlPXt7IGNvbG9yOiAnI2ZmZDcwMCcsIGZvbnRTaXplOiAnMTFweCcsIGZvbnRXZWlnaHQ6IDYwMCwgYmFja2dyb3VuZDogJ3JnYmEoMjU1LCAyMTUsIDAsIDAuMTIpJywgcGFkZGluZzogJzRweCAxMHB4JywgYm9yZGVyUmFkaXVzOiAnMjBweCcsIGJvcmRlcjogJzFweCBzb2xpZCByZ2JhKDI1NSwgMjE1LCAwLCAwLjM1KScsIGZvbnRGYW1pbHk6IFwiJ1BvcHBpbnMnLCBzYW5zLXNlcmlmXCIsIGxldHRlclNwYWNpbmc6ICcwLjA0ZW0nLCB0ZXh0VHJhbnNmb3JtOiAndXBwZXJjYXNlJyB9fT5BZG1pbiBEYXNoYm9hcmQ8L3NwYW4+XG4gICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICA8L2E+XG4gICAgICAgICAgPFRleHQgc3R5bGU9e3sgY29sb3I6ICcjZjFmNWY5JywgbWFyZ2luVG9wOiAnOHB4JywgZm9udFNpemU6ICcxNHB4JywgZm9udFdlaWdodDogNDAwLCBmb250RmFtaWx5OiBcIidQb3BwaW5zJywgc2Fucy1zZXJpZlwiLCBsaW5lSGVpZ2h0OiAxLjUgfX0+XG4gICAgICAgICAgICB7Z3JlZXRpbmd9ISBIZXJlJ3MgeW91ciBwbGF0Zm9ybSBvdmVydmlldyBmb3Ige25vdy50b0xvY2FsZURhdGVTdHJpbmcoJ2VuLVVTJywgeyB3ZWVrZGF5OiAnbG9uZycsIG1vbnRoOiAnbG9uZycsIGRheTogJ251bWVyaWMnLCB5ZWFyOiAnbnVtZXJpYycgfSl9LlxuICAgICAgICAgIDwvVGV4dD5cbiAgICAgICAgPC9kaXY+XG5cbiAgICAgICAgey8qIOKVkOKVkOKVkCBBRE1JTiBTVUlURSBTSE9SVENVVCBCVVRUT05TIOKVkOKVkOKVkCAqL31cbiAgICAgICAgPGRpdiBzdHlsZT17eyBkaXNwbGF5OiAnZmxleCcsIGZsZXhXcmFwOiAnd3JhcCcsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBnYXA6ICc4cHgnLCBtYXhXaWR0aDogJzEwMCUnLCBtYXJnaW5Ub3A6ICc2cHgnIH19PlxuICAgICAgICAgIDxhIFxuICAgICAgICAgICAgaHJlZj1cIi9kYXNoYm9hcmRcIiBcbiAgICAgICAgICAgIHN0eWxlPXt7IGRpc3BsYXk6ICdpbmxpbmUtZmxleCcsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBnYXA6ICc2cHgnLCBjb2xvcjogQy5nb2xkLCBiYWNrZ3JvdW5kQ29sb3I6IEMuZ29sZERpbSwgYm9yZGVyOiBgMXB4IHNvbGlkICR7Qy5nb2xkfWAsIHBhZGRpbmc6ICc3cHggMTJweCcsIGJvcmRlclJhZGl1czogJzhweCcsIHRleHREZWNvcmF0aW9uOiAnbm9uZScsIGZvbnRXZWlnaHQ6IDYwMCwgZm9udFNpemU6ICcxMnB4JywgbGluZUhlaWdodDogMS40LCB0cmFuc2l0aW9uOiAnYWxsIDAuMnMnLCBmb250RmFtaWx5OiBcIidQb3BwaW5zJywgc2Fucy1zZXJpZlwiLCBmbGV4U2hyaW5rOiAwIH19XG4gICAgICAgICAgICBvbk1vdXNlRW50ZXI9e2UgPT4geyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuYmFja2dyb3VuZENvbG9yID0gJ3JnYmEoMjU1LDIxNSwwLDAuMjUpJzsgfX1cbiAgICAgICAgICAgIG9uTW91c2VMZWF2ZT17ZSA9PiB7IGUuY3VycmVudFRhcmdldC5zdHlsZS5iYWNrZ3JvdW5kQ29sb3IgPSBDLmdvbGREaW07IH19XG4gICAgICAgICAgICB0aXRsZT1cIkdvIEJhY2sgVG8gVXNlciBEYXNoYm9hcmRcIlxuICAgICAgICAgID5cbiAgICAgICAgICAgIDxJY29uIGljb249XCJBcnJvd0xlZnRcIiBzaXplPXsxM30gLz4gRGFzaGJvYXJkXG4gICAgICAgICAgPC9hPlxuXG4gICAgICAgICAgPGEgXG4gICAgICAgICAgICBocmVmPVwiL2FkbWluL3JlcG9ydHNcIiBcbiAgICAgICAgICAgIHN0eWxlPXt7IGRpc3BsYXk6ICdpbmxpbmUtZmxleCcsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBnYXA6ICc2cHgnLCBjb2xvcjogJyNmZjZiNmInLCBiYWNrZ3JvdW5kQ29sb3I6ICdyZ2JhKDIyOSw1Nyw1MywwLjEyKScsIGJvcmRlcjogJzFweCBzb2xpZCByZ2JhKDIyOSw1Nyw1MywwLjMpJywgcGFkZGluZzogJzdweCAxMnB4JywgYm9yZGVyUmFkaXVzOiAnOHB4JywgdGV4dERlY29yYXRpb246ICdub25lJywgZm9udFdlaWdodDogNjAwLCBmb250U2l6ZTogJzEycHgnLCBsaW5lSGVpZ2h0OiAxLjQsIHRyYW5zaXRpb246ICdhbGwgMC4ycycsIGZsZXhTaHJpbms6IDAgfX1cbiAgICAgICAgICAgIG9uTW91c2VFbnRlcj17ZSA9PiB7IGUuY3VycmVudFRhcmdldC5zdHlsZS5iYWNrZ3JvdW5kQ29sb3IgPSAncmdiYSgyMjksNTcsNTMsMC4yNSknOyB9fVxuICAgICAgICAgICAgb25Nb3VzZUxlYXZlPXtlID0+IHsgZS5jdXJyZW50VGFyZ2V0LnN0eWxlLmJhY2tncm91bmRDb2xvciA9ICdyZ2JhKDIyOSw1Nyw1MywwLjEyKSc7IH19XG4gICAgICAgICAgICB0aXRsZT1cIk1vZGVyYXRpb24gJiBNb2QgUmVwb3J0cyBDb25zb2xlXCJcbiAgICAgICAgICA+XG4gICAgICAgICAgICA8SWNvbiBpY29uPVwiRmxhZ1wiIHNpemU9ezEzfSAvPiBSZXBvcnRzXG4gICAgICAgICAgPC9hPlxuXG4gICAgICAgICAgPGEgXG4gICAgICAgICAgICBocmVmPVwiL2FkbWluL3N1cHBvcnRcIiBcbiAgICAgICAgICAgIHN0eWxlPXt7IGRpc3BsYXk6ICdpbmxpbmUtZmxleCcsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBnYXA6ICc2cHgnLCBjb2xvcjogJyM2NGI1ZjYnLCBiYWNrZ3JvdW5kQ29sb3I6ICdyZ2JhKDMzLDE1MCwyNDMsMC4xMiknLCBib3JkZXI6ICcxcHggc29saWQgcmdiYSgzMywxNTAsMjQzLDAuMyknLCBwYWRkaW5nOiAnN3B4IDEycHgnLCBib3JkZXJSYWRpdXM6ICc4cHgnLCB0ZXh0RGVjb3JhdGlvbjogJ25vbmUnLCBmb250V2VpZ2h0OiA2MDAsIGZvbnRTaXplOiAnMTJweCcsIGxpbmVIZWlnaHQ6IDEuNCwgdHJhbnNpdGlvbjogJ2FsbCAwLjJzJywgZmxleFNocmluazogMCB9fVxuICAgICAgICAgICAgb25Nb3VzZUVudGVyPXtlID0+IHsgZS5jdXJyZW50VGFyZ2V0LnN0eWxlLmJhY2tncm91bmRDb2xvciA9ICdyZ2JhKDMzLDE1MCwyNDMsMC4yNSknOyB9fVxuICAgICAgICAgICAgb25Nb3VzZUxlYXZlPXtlID0+IHsgZS5jdXJyZW50VGFyZ2V0LnN0eWxlLmJhY2tncm91bmRDb2xvciA9ICdyZ2JhKDMzLDE1MCwyNDMsMC4xMiknOyB9fVxuICAgICAgICAgICAgdGl0bGU9XCJMaXZlIFN1cHBvcnQgJiBJbnF1aXJpZXMgQ29uc29sZVwiXG4gICAgICAgICAgPlxuICAgICAgICAgICAgPEljb24gaWNvbj1cIkhlbHBDaXJjbGVcIiBzaXplPXsxM30gLz4gU3VwcG9ydFxuICAgICAgICAgIDwvYT5cblxuICAgICAgICAgIDxhIFxuICAgICAgICAgICAgaHJlZj1cIi9hZG1pbi9zdGF0dXNcIiBcbiAgICAgICAgICAgIHRhcmdldD1cIl9ibGFua1wiIFxuICAgICAgICAgICAgcmVsPVwibm9vcGVuZXIgbm9yZWZlcnJlclwiIFxuICAgICAgICAgICAgc3R5bGU9e3sgZGlzcGxheTogJ2lubGluZS1mbGV4JywgYWxpZ25JdGVtczogJ2NlbnRlcicsIGdhcDogJzZweCcsIGNvbG9yOiAnIzgxYzc4NCcsIGJhY2tncm91bmRDb2xvcjogJ3JnYmEoNjcsMTYwLDcxLDAuMTIpJywgYm9yZGVyOiAnMXB4IHNvbGlkIHJnYmEoNjcsMTYwLDcxLDAuMyknLCBwYWRkaW5nOiAnN3B4IDEycHgnLCBib3JkZXJSYWRpdXM6ICc4cHgnLCB0ZXh0RGVjb3JhdGlvbjogJ25vbmUnLCBmb250V2VpZ2h0OiA2MDAsIGZvbnRTaXplOiAnMTJweCcsIGxpbmVIZWlnaHQ6IDEuNCwgdHJhbnNpdGlvbjogJ2FsbCAwLjJzJywgZmxleFNocmluazogMCB9fVxuICAgICAgICAgICAgb25Nb3VzZUVudGVyPXtlID0+IHsgZS5jdXJyZW50VGFyZ2V0LnN0eWxlLmJhY2tncm91bmRDb2xvciA9ICdyZ2JhKDY3LDE2MCw3MSwwLjI1KSc7IH19XG4gICAgICAgICAgICBvbk1vdXNlTGVhdmU9e2UgPT4geyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuYmFja2dyb3VuZENvbG9yID0gJ3JnYmEoNjcsMTYwLDcxLDAuMTIpJzsgfX1cbiAgICAgICAgICAgIHRpdGxlPVwiTGl2ZSBTZXJ2ZXIgRGlhZ25vc3RpY3MgJiBIZWFsdGhcIlxuICAgICAgICAgID5cbiAgICAgICAgICAgIDxJY29uIGljb249XCJBY3Rpdml0eVwiIHNpemU9ezEzfSAvPiBEaWFnbm9zdGljc1xuICAgICAgICAgIDwvYT5cblxuICAgICAgICAgIDxhIFxuICAgICAgICAgICAgaHJlZj1cIi9hZG1pbi9tdXNpY1wiIFxuICAgICAgICAgICAgc3R5bGU9e3sgZGlzcGxheTogJ2lubGluZS1mbGV4JywgYWxpZ25JdGVtczogJ2NlbnRlcicsIGdhcDogJzZweCcsIGNvbG9yOiAnI2JhNjhjOCcsIGJhY2tncm91bmRDb2xvcjogJ3JnYmEoMTg2LDEwNCwyMDAsMC4xMiknLCBib3JkZXI6ICcxcHggc29saWQgcmdiYSgxODYsMTA0LDIwMCwwLjMpJywgcGFkZGluZzogJzdweCAxMnB4JywgYm9yZGVyUmFkaXVzOiAnOHB4JywgdGV4dERlY29yYXRpb246ICdub25lJywgZm9udFdlaWdodDogNjAwLCBmb250U2l6ZTogJzEycHgnLCBsaW5lSGVpZ2h0OiAxLjQsIHRyYW5zaXRpb246ICdhbGwgMC4ycycsIGZsZXhTaHJpbms6IDAgfX1cbiAgICAgICAgICAgIG9uTW91c2VFbnRlcj17ZSA9PiB7IGUuY3VycmVudFRhcmdldC5zdHlsZS5iYWNrZ3JvdW5kQ29sb3IgPSAncmdiYSgxODYsMTA0LDIwMCwwLjI1KSc7IH19XG4gICAgICAgICAgICBvbk1vdXNlTGVhdmU9e2UgPT4geyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuYmFja2dyb3VuZENvbG9yID0gJ3JnYmEoMTg2LDEwNCwyMDAsMC4xMiknOyB9fVxuICAgICAgICAgICAgdGl0bGU9XCJNdXNpYyAmIFBsYXlsaXN0IE1hbmFnZXJcIlxuICAgICAgICAgID5cbiAgICAgICAgICAgIDxJY29uIGljb249XCJNdXNpY1wiIHNpemU9ezEzfSAvPiBNdXNpY1xuICAgICAgICAgIDwvYT5cblxuICAgICAgICAgIDxhIFxuICAgICAgICAgICAgaHJlZj1cIi9hZG1pbi9ldmVudHNcIiBcbiAgICAgICAgICAgIHN0eWxlPXt7IGRpc3BsYXk6ICdpbmxpbmUtZmxleCcsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBnYXA6ICc2cHgnLCBjb2xvcjogJyNmZmI3NGQnLCBiYWNrZ3JvdW5kQ29sb3I6ICdyZ2JhKDI1NSwxNTIsMCwwLjEyKScsIGJvcmRlcjogJzFweCBzb2xpZCByZ2JhKDI1NSwxNTIsMCwwLjMpJywgcGFkZGluZzogJzdweCAxMnB4JywgYm9yZGVyUmFkaXVzOiAnOHB4JywgdGV4dERlY29yYXRpb246ICdub25lJywgZm9udFdlaWdodDogNjAwLCBmb250U2l6ZTogJzEycHgnLCBsaW5lSGVpZ2h0OiAxLjQsIHRyYW5zaXRpb246ICdhbGwgMC4ycycsIGZsZXhTaHJpbms6IDAgfX1cbiAgICAgICAgICAgIG9uTW91c2VFbnRlcj17ZSA9PiB7IGUuY3VycmVudFRhcmdldC5zdHlsZS5iYWNrZ3JvdW5kQ29sb3IgPSAncmdiYSgyNTUsMTUyLDAsMC4yNSknOyB9fVxuICAgICAgICAgICAgb25Nb3VzZUxlYXZlPXtlID0+IHsgZS5jdXJyZW50VGFyZ2V0LnN0eWxlLmJhY2tncm91bmRDb2xvciA9ICdyZ2JhKDI1NSwxNTIsMCwwLjEyKSc7IH19XG4gICAgICAgICAgICB0aXRsZT1cIlJlZ2lvbmFsIEV2ZW50cyAmIEZlc3RpdmFsc1wiXG4gICAgICAgICAgPlxuICAgICAgICAgICAgPEljb24gaWNvbj1cIkNhbGVuZGFyXCIgc2l6ZT17MTN9IC8+IEV2ZW50c1xuICAgICAgICAgIDwvYT5cblxuICAgICAgICAgIDxhIFxuICAgICAgICAgICAgaHJlZj1cIi9hZG1pbi9tYWlsYm94XCIgXG4gICAgICAgICAgICBzdHlsZT17eyBkaXNwbGF5OiAnaW5saW5lLWZsZXgnLCBhbGlnbkl0ZW1zOiAnY2VudGVyJywgZ2FwOiAnNnB4JywgY29sb3I6ICcjMzhiZGY4JywgYmFja2dyb3VuZENvbG9yOiAncmdiYSg1NiwxODksMjQ4LDAuMTIpJywgYm9yZGVyOiAnMXB4IHNvbGlkIHJnYmEoNTYsMTg5LDI0OCwwLjMpJywgcGFkZGluZzogJzdweCAxMnB4JywgYm9yZGVyUmFkaXVzOiAnOHB4JywgdGV4dERlY29yYXRpb246ICdub25lJywgZm9udFdlaWdodDogNjAwLCBmb250U2l6ZTogJzEycHgnLCBsaW5lSGVpZ2h0OiAxLjQsIHRyYW5zaXRpb246ICdhbGwgMC4ycycsIGZsZXhTaHJpbms6IDAgfX1cbiAgICAgICAgICAgIG9uTW91c2VFbnRlcj17ZSA9PiB7IGUuY3VycmVudFRhcmdldC5zdHlsZS5iYWNrZ3JvdW5kQ29sb3IgPSAncmdiYSg1NiwxODksMjQ4LDAuMjUpJzsgfX1cbiAgICAgICAgICAgIG9uTW91c2VMZWF2ZT17ZSA9PiB7IGUuY3VycmVudFRhcmdldC5zdHlsZS5iYWNrZ3JvdW5kQ29sb3IgPSAncmdiYSg1NiwxODksMjQ4LDAuMTIpJzsgfX1cbiAgICAgICAgICAgIHRpdGxlPVwiVW5pZmllZCBBZG1pbiBNYWlsYm94LCBBdXRvLVJlcGxpZXMsIEFJIERyYWZ0cyAmIEVtYWlsIExvZ3NcIlxuICAgICAgICAgID5cbiAgICAgICAgICAgIDxJY29uIGljb249XCJNYWlsXCIgc2l6ZT17MTN9IC8+IE1haWxib3hcbiAgICAgICAgICA8L2E+XG5cbiAgICAgICAgICA8YSBcbiAgICAgICAgICAgIGhyZWY9XCIvaG9tZVwiIFxuICAgICAgICAgICAgdGFyZ2V0PVwiX2JsYW5rXCIgXG4gICAgICAgICAgICByZWw9XCJub29wZW5lciBub3JlZmVycmVyXCIgXG4gICAgICAgICAgICBzdHlsZT17eyBkaXNwbGF5OiAnaW5saW5lLWZsZXgnLCBhbGlnbkl0ZW1zOiAnY2VudGVyJywgZ2FwOiAnNnB4JywgY29sb3I6ICcjZmZmZmZmJywgYmFja2dyb3VuZENvbG9yOiBDLnN1cmZhY2VBbHQsIGJvcmRlcjogYDFweCBzb2xpZCAke0MuYm9yZGVyfWAsIHBhZGRpbmc6ICc3cHggMTJweCcsIGJvcmRlclJhZGl1czogJzhweCcsIHRleHREZWNvcmF0aW9uOiAnbm9uZScsIGZvbnRXZWlnaHQ6IDYwMCwgZm9udFNpemU6ICcxMnB4JywgbGluZUhlaWdodDogMS40LCB0cmFuc2l0aW9uOiAnYWxsIDAuMnMnLCBmbGV4U2hyaW5rOiAwIH19XG4gICAgICAgICAgICBvbk1vdXNlRW50ZXI9e2UgPT4geyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuYm9yZGVyQ29sb3IgPSBDLmdvbGQ7IGUuY3VycmVudFRhcmdldC5zdHlsZS5jb2xvciA9IEMuZ29sZDsgfX1cbiAgICAgICAgICAgIG9uTW91c2VMZWF2ZT17ZSA9PiB7IGUuY3VycmVudFRhcmdldC5zdHlsZS5ib3JkZXJDb2xvciA9IEMuYm9yZGVyOyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuY29sb3IgPSAnI2ZmZmZmZic7IH19XG4gICAgICAgICAgICB0aXRsZT1cIk9wZW4gTGl2ZSBQdWJsaWMgU2l0ZVwiXG4gICAgICAgICAgPlxuICAgICAgICAgICAgPEljb24gaWNvbj1cIkdsb2JlXCIgc2l6ZT17MTN9IC8+IExpdmUgU2l0ZVxuICAgICAgICAgIDwvYT5cbiAgICAgICAgPC9kaXY+XG4gICAgICA8L2Rpdj5cblxuICAgICAgey8qIOKVkOKVkOKVkCBTVEFUIENBUkRTIOKVkOKVkOKVkCAqL31cbiAgICAgIDxkaXYgc3R5bGU9e3sgZGlzcGxheTogJ2ZsZXgnLCBmbGV4V3JhcDogJ3dyYXAnLCBnYXA6ICcxNnB4JywgbWFyZ2luQm90dG9tOiAnMjRweCcgfX0+XG4gICAgICAgIDxTdGF0Q2FyZCBpY29uPVwiVXNlcnNcIiBsYWJlbD1cIlRvdGFsIFVzZXJzXCIgdmFsdWU9eyhzdGF0cy50b3RhbFVzZXJzIHx8IDApLnRvTG9jYWxlU3RyaW5nKCl9IGRlbHRhPXtzdGF0cy5uZXdVc2Vyc1RoaXNNb250aH0gYWNjZW50Q29sb3I9e0MuYmx1ZX0gLz5cbiAgICAgICAgPFN0YXRDYXJkIGljb249XCJDcHVcIiBsYWJlbD1cIkJvdCAmIFRvb2wgQWNjb3VudHNcIiB2YWx1ZT17KHN0YXRzLnRvdGFsQm90QWNjb3VudHMgfHwgMCkudG9Mb2NhbGVTdHJpbmcoKX0gYWNjZW50Q29sb3I9XCIjYTg1NWY3XCIgLz5cbiAgICAgICAgPFN0YXRDYXJkIGljb249XCJQYWNrYWdlXCIgbGFiZWw9XCJUb3RhbCBNb2RzXCIgdmFsdWU9eyhzdGF0cy50b3RhbE1vZHMgfHwgMCkudG9Mb2NhbGVTdHJpbmcoKX0gZGVsdGE9e3N0YXRzLm5ld01vZHNUaGlzTW9udGh9IGFjY2VudENvbG9yPXtDLmdvbGR9IC8+XG4gICAgICAgIDxTdGF0Q2FyZCBpY29uPVwiRG93bmxvYWRcIiBsYWJlbD1cIlRvdGFsIERvd25sb2Fkc1wiIHZhbHVlPXsoc3RhdHMudG90YWxEb3dubG9hZHMgfHwgMCkudG9Mb2NhbGVTdHJpbmcoKX0gYWNjZW50Q29sb3I9e0MuZ3JlZW59IC8+XG4gICAgICAgIDxTdGF0Q2FyZCBpY29uPVwiRXllXCIgbGFiZWw9XCJUb3RhbCBWaWV3c1wiIHZhbHVlPXsoc3RhdHMudG90YWxWaWV3cyB8fCAwKS50b0xvY2FsZVN0cmluZygpfSBhY2NlbnRDb2xvcj17Qy5wdXJwbGV9IC8+XG4gICAgICA8L2Rpdj5cblxuICAgICAgey8qIOKVkOKVkOKVkCBBVVRPTUFUSU9OICYgU0VSVklDRSBBQ0NPVU5UUyBTVU1NQVJZIOKVkOKVkOKVkCAqL31cbiAgICAgIDxkaXYgc3R5bGU9e3sgLi4uY2FyZFN0eWxlKCcjYTg1NWY3JyksIG1hcmdpbkJvdHRvbTogJzI0cHgnLCBkaXNwbGF5OiAnZmxleCcsIGZsZXhXcmFwOiAnd3JhcCcsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBqdXN0aWZ5Q29udGVudDogJ3NwYWNlLWJldHdlZW4nLCBnYXA6ICcxNHB4JyB9fT5cbiAgICAgICAgPGRpdj5cbiAgICAgICAgICA8VGV4dCBzdHlsZT17eyBjb2xvcjogJyMyMmQzZWUnLCBmb250U2l6ZTogJzEycHgnLCBmb250V2VpZ2h0OiA3MDAsIHRleHRUcmFuc2Zvcm06ICd1cHBlcmNhc2UnLCBsZXR0ZXJTcGFjaW5nOiAnMC4wNmVtJyB9fT5cbiAgICAgICAgICAgIEF1dG9tYXRpb24gJiBTZXJ2aWNlIEZsZWV0XG4gICAgICAgICAgPC9UZXh0PlxuICAgICAgICAgIDxUZXh0IHN0eWxlPXt7IGNvbG9yOiBDLnRleHRNdXRlZCwgZm9udFNpemU6ICcxM3B4JywgbWFyZ2luVG9wOiAnNHB4JyB9fT5cbiAgICAgICAgICAgIEJvdCBSb2xlIEFjY291bnRzOiA8c3Ryb25nIHN0eWxlPXt7IGNvbG9yOiAnI2MwODRmYycgfX0+e3N0YXRzLmJvdFJvbGVBY2NvdW50cyB8fCAwfTwvc3Ryb25nPiAmYnVsbDsgVG9vbCBBY2NvdW50czogPHN0cm9uZyBzdHlsZT17eyBjb2xvcjogJyMyMmQzZWUnIH19PntzdGF0cy50b29sQWNjb3VudHMgfHwgMH08L3N0cm9uZz4gJmJ1bGw7IFRvdGFsIEF1dG9tYXRlZCBBY2NvdW50czogPHN0cm9uZyBzdHlsZT17eyBjb2xvcjogQy5nb2xkIH19PntzdGF0cy50b3RhbEJvdEFjY291bnRzIHx8IDB9PC9zdHJvbmc+XG4gICAgICAgICAgPC9UZXh0PlxuICAgICAgICA8L2Rpdj5cbiAgICAgICAgPGRpdiBzdHlsZT17eyBkaXNwbGF5OiAnZmxleCcsIGdhcDogJzEwcHgnLCBmbGV4V3JhcDogJ3dyYXAnIH19PlxuICAgICAgICAgIDxhIGhyZWY9XCIvYWRtaW4vcmVzb3VyY2VzL1VzZXI/ZmlsdGVycy5yb2xlPWJvdFwiIHN0eWxlPXt7IHBhZGRpbmc6ICc3cHggMTRweCcsIGJvcmRlclJhZGl1czogJzhweCcsIGJhY2tncm91bmQ6ICdyZ2JhKDE2OCw4NSwyNDcsMC4xNiknLCBib3JkZXI6ICcxcHggc29saWQgcmdiYSgxNjgsODUsMjQ3LDAuNTUpJywgY29sb3I6ICcjZTlkNWZmJywgZm9udFNpemU6ICcxMnB4JywgZm9udFdlaWdodDogNjAwLCB0ZXh0RGVjb3JhdGlvbjogJ25vbmUnIH19PlxuICAgICAgICAgICAgRmlsdGVyIEJvdCBSb2xlICh7c3RhdHMuYm90Um9sZUFjY291bnRzIHx8IDB9KVxuICAgICAgICAgIDwvYT5cbiAgICAgICAgICA8YSBocmVmPVwiL2FkbWluL3Jlc291cmNlcy9Vc2VyP2ZpbHRlcnMuaXNCb3Q9dHJ1ZVwiIHN0eWxlPXt7IHBhZGRpbmc6ICc3cHggMTRweCcsIGJvcmRlclJhZGl1czogJzhweCcsIGJhY2tncm91bmQ6ICdyZ2JhKDM0LDIxMSwyMzgsMC4xNCknLCBib3JkZXI6ICcxcHggc29saWQgcmdiYSgzNCwyMTEsMjM4LDAuNSknLCBjb2xvcjogJyNhNWYzZmMnLCBmb250U2l6ZTogJzEycHgnLCBmb250V2VpZ2h0OiA2MDAsIHRleHREZWNvcmF0aW9uOiAnbm9uZScgfX0+XG4gICAgICAgICAgICBBbGwgQm90ICZhbXA7IFRvb2wgRmxhZ3MgKHtzdGF0cy50b3RhbEJvdEFjY291bnRzIHx8IDB9KVxuICAgICAgICAgIDwvYT5cbiAgICAgICAgPC9kaXY+XG4gICAgICA8L2Rpdj5cblxuICAgICAgey8qIOKVkOKVkOKVkCBBQ1RJT04gUkVRVUlSRUQg4pWQ4pWQ4pWQICovfVxuICAgICAgPGRpdiBzdHlsZT17eyBkaXNwbGF5OiAnZmxleCcsIGZsZXhXcmFwOiAnd3JhcCcsIGdhcDogJzE0cHgnLCBtYXJnaW5Cb3R0b206ICczMnB4JyB9fT5cbiAgICAgICAgPEFjdGlvbkNhcmQgaWNvbj1cIkZsYWdcIiBsYWJlbD1cIlBlbmRpbmcgUmVwb3J0c1wiIGNvdW50PXthY3Rpb25SZXF1aXJlZC5wZW5kaW5nUmVwb3J0cyB8fCAwfSBhY2NlbnRDb2xvcj17Qy5yZWR9IHJlc291cmNlSWQ9XCJSZXBvcnRcIiAvPlxuICAgICAgICA8QWN0aW9uQ2FyZCBpY29uPVwiQ2hlY2tTcXVhcmVcIiBsYWJlbD1cIlBlbmRpbmcgQXBwcm92YWxzXCIgY291bnQ9e2FjdGlvblJlcXVpcmVkLnBlbmRpbmdBcHByb3ZhbHMgfHwgMH0gYWNjZW50Q29sb3I9e0Mub3JhbmdlfSByZXNvdXJjZUlkPVwiRmlsZVwiIC8+XG4gICAgICAgIDxBY3Rpb25DYXJkIGljb249XCJIZWxwQ2lyY2xlXCIgbGFiZWw9XCJPcGVuIFRpY2tldHNcIiBjb3VudD17YWN0aW9uUmVxdWlyZWQub3BlblRpY2tldHMgfHwgMH0gYWNjZW50Q29sb3I9e0MuYmx1ZX0gcmVzb3VyY2VJZD1cIlN1cHBvcnRUaWNrZXRcIiAvPlxuICAgICAgPC9kaXY+XG5cbiAgICAgIHsvKiDilZDilZDilZAgQ0hBUlRTIFJPVyDilZDilZDilZAgKi99XG4gICAgICA8ZGl2IHN0eWxlPXt7IGRpc3BsYXk6ICdmbGV4JywgZmxleFdyYXA6ICd3cmFwJywgZ2FwOiAnMjBweCcsIG1hcmdpbkJvdHRvbTogJzMycHgnIH19PlxuICAgICAgICB7LyogVXNlciBHcm93dGggQ2hhcnQgKi99XG4gICAgICAgIDxCb3ggc3R5bGU9e3sgLi4uY2FyZFN0eWxlKCksIGZsZXg6ICcyIDEgMzIwcHgnLCBtaW5XaWR0aDogMCwgd2lkdGg6ICcxMDAlJyB9fT5cbiAgICAgICAgICA8ZGl2IHN0eWxlPXt7IGRpc3BsYXk6ICdmbGV4JywgYWxpZ25JdGVtczogJ2NlbnRlcicsIGdhcDogJzhweCcsIG1hcmdpbkJvdHRvbTogJzE4cHgnIH19PlxuICAgICAgICAgICAgPEljb24gaWNvbj1cIkFjdGl2aXR5XCIgY29sb3I9e0MuZ29sZH0gLz5cbiAgICAgICAgICAgIDxINSBzdHlsZT17eyBjb2xvcjogQy50ZXh0LCBtYXJnaW46IDAsIGZvbnRGYW1pbHk6IFwiJ1BvcHBpbnMnLCBzYW5zLXNlcmlmXCIgfX0+VXNlciBHcm93dGg8L0g1PlxuICAgICAgICAgICAgPEJhZGdlIHN0eWxlPXt7IG1hcmdpbkxlZnQ6ICc4cHgnLCBiYWNrZ3JvdW5kQ29sb3I6IEMuZ29sZERpbSwgY29sb3I6IEMuZ29sZCwgYm9yZGVyOiAnbm9uZScsIGZvbnRGYW1pbHk6IFwiJ1BvcHBpbnMnLCBzYW5zLXNlcmlmXCIgfX0+MzAgZGF5czwvQmFkZ2U+XG4gICAgICAgICAgPC9kaXY+XG4gICAgICAgICAge2dyb3d0aENoYXJ0RGF0YS5sZW5ndGggPiAwID8gKFxuICAgICAgICAgICAgPEFyZWFDaGFydCBkYXRhPXtncm93dGhDaGFydERhdGF9IGNvbG9yPXtDLmdvbGR9IHdpZHRoPXs1MDB9IGhlaWdodD17MTcwfSAvPlxuICAgICAgICAgICkgOiAoXG4gICAgICAgICAgICA8ZGl2IHN0eWxlPXt7IGhlaWdodDogMTYwLCBkaXNwbGF5OiAnZmxleCcsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBqdXN0aWZ5Q29udGVudDogJ2NlbnRlcicgfX0+XG4gICAgICAgICAgICAgIDxUZXh0IHN0eWxlPXt7IGNvbG9yOiBDLnRleHREaW0sIGZvbnRGYW1pbHk6IFwiJ1BvcHBpbnMnLCBzYW5zLXNlcmlmXCIgfX0+Tm8gdXNlciBzaWdudXBzIGluIHRoZSBsYXN0IDMwIGRheXMuPC9UZXh0PlxuICAgICAgICAgICAgPC9kaXY+XG4gICAgICAgICAgKX1cbiAgICAgICAgPC9Cb3g+XG5cbiAgICAgICAgey8qIFBsYXRmb3JtIERvbnV0ICovfVxuICAgICAgICA8Qm94IHN0eWxlPXt7IC4uLmNhcmRTdHlsZSgpLCBmbGV4OiAnMSAxIDI4MHB4JywgbWluV2lkdGg6IDAsIHdpZHRoOiAnMTAwJScgfX0+XG4gICAgICAgICAgPGRpdiBzdHlsZT17eyBkaXNwbGF5OiAnZmxleCcsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBnYXA6ICc4cHgnLCBtYXJnaW5Cb3R0b206ICcxOHB4JyB9fT5cbiAgICAgICAgICAgIDxJY29uIGljb249XCJQaWVDaGFydFwiIGNvbG9yPXtDLmJsdWV9IC8+XG4gICAgICAgICAgICA8SDUgc3R5bGU9e3sgY29sb3I6IEMudGV4dCwgbWFyZ2luOiAwLCBmb250RmFtaWx5OiBcIidQb3BwaW5zJywgc2Fucy1zZXJpZlwiIH19Pk1vZHMgYnkgUGxhdGZvcm08L0g1PlxuICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgIHttb2RzQnlQbGF0Zm9ybS5sZW5ndGggPiAwID8gKFxuICAgICAgICAgICAgPERvbnV0Q2hhcnQgZGF0YT17bW9kc0J5UGxhdGZvcm19IHNpemU9ezE4MH0gLz5cbiAgICAgICAgICApIDogKFxuICAgICAgICAgICAgPGRpdiBzdHlsZT17eyBoZWlnaHQ6IDE2MCwgZGlzcGxheTogJ2ZsZXgnLCBhbGlnbkl0ZW1zOiAnY2VudGVyJywganVzdGlmeUNvbnRlbnQ6ICdjZW50ZXInIH19PlxuICAgICAgICAgICAgICA8VGV4dCBzdHlsZT17eyBjb2xvcjogQy50ZXh0RGltLCBmb250RmFtaWx5OiBcIidQb3BwaW5zJywgc2Fucy1zZXJpZlwiIH19Pk5vIHBsYXRmb3JtIGRhdGEgYXZhaWxhYmxlLjwvVGV4dD5cbiAgICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgICl9XG4gICAgICAgIDwvQm94PlxuICAgICAgPC9kaXY+XG5cbiAgICAgIHsvKiDilZDilZDilZAgUkVDRU5UIEFDVElWSVRZIFJPVyDilZDilZDilZAgKi99XG4gICAgICA8ZGl2IHN0eWxlPXt7IGRpc3BsYXk6ICdmbGV4JywgZmxleFdyYXA6ICd3cmFwJywgZ2FwOiAnMjBweCcsIG1hcmdpbkJvdHRvbTogJzMycHgnIH19PlxuICAgICAgICB7LyogUmVjZW50IFVzZXJzICovfVxuICAgICAgICA8Qm94IHN0eWxlPXt7IC4uLmNhcmRTdHlsZSgpLCBmbGV4OiAnMSAxIDMyMHB4JywgbWluV2lkdGg6IDAsIHdpZHRoOiAnMTAwJScgfX0+XG4gICAgICAgICAgPGRpdiBzdHlsZT17eyBkaXNwbGF5OiAnZmxleCcsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBnYXA6ICc4cHgnLCBtYXJnaW5Cb3R0b206ICcxOHB4JyB9fT5cbiAgICAgICAgICAgIDxJY29uIGljb249XCJVc2Vyc1wiIGNvbG9yPXtDLmJsdWV9IC8+XG4gICAgICAgICAgICA8SDUgc3R5bGU9e3sgY29sb3I6IEMudGV4dCwgbWFyZ2luOiAwLCBmb250RmFtaWx5OiBcIidQb3BwaW5zJywgc2Fucy1zZXJpZlwiIH19PlJlY2VudCBVc2VyczwvSDU+XG4gICAgICAgICAgICA8YSBocmVmPVwiL2FkbWluL3Jlc291cmNlcy9Vc2VyXCIgc3R5bGU9e3sgbWFyZ2luTGVmdDogJ2F1dG8nLCBjb2xvcjogQy5nb2xkLCBmb250U2l6ZTogJzEycHgnLCB0ZXh0RGVjb3JhdGlvbjogJ25vbmUnLCBmb250V2VpZ2h0OiA2MDAsIGZvbnRGYW1pbHk6IFwiJ1BvcHBpbnMnLCBzYW5zLXNlcmlmXCIgfX0+VmlldyBBbGwg4oaSPC9hPlxuICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgIHtyZWNlbnRVc2Vycy5sZW5ndGggPiAwID8gKFxuICAgICAgICAgICAgPGRpdiBzdHlsZT17eyBvdmVyZmxvd1g6ICdhdXRvJywgd2lkdGg6ICcxMDAlJywgV2Via2l0T3ZlcmZsb3dTY3JvbGxpbmc6ICd0b3VjaCcgfX0+XG4gICAgICAgICAgICAgIDx0YWJsZSBzdHlsZT17eyB3aWR0aDogJzEwMCUnLCBib3JkZXJDb2xsYXBzZTogJ2NvbGxhcHNlJywgbWluV2lkdGg6ICczMDBweCcgfX0+XG4gICAgICAgICAgICAgICAgPHRoZWFkPlxuICAgICAgICAgICAgICAgICAgPHRyIHN0eWxlPXt7IGJvcmRlckJvdHRvbTogYDFweCBzb2xpZCAke0MuYm9yZGVyfWAgfX0+XG4gICAgICAgICAgICAgICAgICAgIDx0aCBzdHlsZT17eyB0ZXh0QWxpZ246ICdsZWZ0JywgcGFkZGluZzogJzhweCAwJywgY29sb3I6ICcjOTRhM2I4JywgZm9udFNpemU6ICcxMXB4JywgdGV4dFRyYW5zZm9ybTogJ3VwcGVyY2FzZScsIGxldHRlclNwYWNpbmc6ICcwLjA2ZW0nLCBmb250V2VpZ2h0OiA2MDAgfX0+VXNlcm5hbWU8L3RoPlxuICAgICAgICAgICAgICAgICAgICA8dGggc3R5bGU9e3sgdGV4dEFsaWduOiAnbGVmdCcsIHBhZGRpbmc6ICc4cHggMCcsIGNvbG9yOiAnIzk0YTNiOCcsIGZvbnRTaXplOiAnMTFweCcsIHRleHRUcmFuc2Zvcm06ICd1cHBlcmNhc2UnLCBsZXR0ZXJTcGFjaW5nOiAnMC4wNmVtJywgZm9udFdlaWdodDogNjAwIH19PlJvbGU8L3RoPlxuICAgICAgICAgICAgICAgICAgICA8dGggc3R5bGU9e3sgdGV4dEFsaWduOiAncmlnaHQnLCBwYWRkaW5nOiAnOHB4IDAnLCBjb2xvcjogJyM5NGEzYjgnLCBmb250U2l6ZTogJzExcHgnLCB0ZXh0VHJhbnNmb3JtOiAndXBwZXJjYXNlJywgbGV0dGVyU3BhY2luZzogJzAuMDZlbScsIGZvbnRXZWlnaHQ6IDYwMCB9fT5Kb2luZWQ8L3RoPlxuICAgICAgICAgICAgICAgICAgPC90cj5cbiAgICAgICAgICAgICAgICA8L3RoZWFkPlxuICAgICAgICAgICAgICAgIDx0Ym9keT5cbiAgICAgICAgICAgICAgICAgIHtyZWNlbnRVc2Vycy5tYXAoKHUsIGkpID0+IChcbiAgICAgICAgICAgICAgICAgICAgPHRyIGtleT17aX0gc3R5bGU9e3sgYm9yZGVyQm90dG9tOiBgMXB4IHNvbGlkICR7Qy5ib3JkZXJ9YCB9fT5cbiAgICAgICAgICAgICAgICAgICAgICA8dGQgc3R5bGU9e3sgcGFkZGluZzogJzEwcHggMCcsIGNvbG9yOiBDLnRleHQsIGZvbnRTaXplOiAnMTNweCcsIGZvbnRXZWlnaHQ6IDUwMCB9fT57dS51c2VybmFtZX08L3RkPlxuICAgICAgICAgICAgICAgICAgICAgIDx0ZCBzdHlsZT17eyBwYWRkaW5nOiAnMTBweCAwJyB9fT5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxzcGFuIHN0eWxlPXt7XG4gICAgICAgICAgICAgICAgICAgICAgICAgIGZvbnRTaXplOiAnMTFweCcsXG4gICAgICAgICAgICAgICAgICAgICAgICAgIHBhZGRpbmc6ICczcHggOHB4JyxcbiAgICAgICAgICAgICAgICAgICAgICAgICAgYm9yZGVyUmFkaXVzOiAnNnB4JyxcbiAgICAgICAgICAgICAgICAgICAgICAgICAgYmFja2dyb3VuZENvbG9yOiB1LnJvbGUgPT09ICdvd25lcicgPyBgJHtDLnJlZH0yMmAgOiB1LnJvbGUgPT09ICdhZG1pbicgPyBgJHtDLmdvbGR9MjBgIDogdS5yb2xlID09PSAnYm90JyA/ICdyZ2JhKDE2OCw4NSwyNDcsMC4yMiknIDogYCR7Qy5ibHVlfTIwYCxcbiAgICAgICAgICAgICAgICAgICAgICAgICAgY29sb3I6IHUucm9sZSA9PT0gJ293bmVyJyA/IEMucmVkIDogdS5yb2xlID09PSAnYWRtaW4nID8gQy5nb2xkIDogdS5yb2xlID09PSAnYm90JyA/ICcjMjJkM2VlJyA6IEMuYmx1ZSxcbiAgICAgICAgICAgICAgICAgICAgICAgICAgZm9udFdlaWdodDogNjAwXG4gICAgICAgICAgICAgICAgICAgICAgICB9fT57dS5yb2xlIHx8ICd1c2VyJ308L3NwYW4+XG4gICAgICAgICAgICAgICAgICAgICAgPC90ZD5cbiAgICAgICAgICAgICAgICAgICAgICA8dGQgc3R5bGU9e3sgcGFkZGluZzogJzEwcHggMCcsIGNvbG9yOiBDLnRleHRNdXRlZCwgZm9udFNpemU6ICcxMnB4JywgdGV4dEFsaWduOiAncmlnaHQnIH19PntmbXREYXRlKHUuZGF0ZSl9PC90ZD5cbiAgICAgICAgICAgICAgICAgICAgPC90cj5cbiAgICAgICAgICAgICAgICAgICkpfVxuICAgICAgICAgICAgICAgIDwvdGJvZHk+XG4gICAgICAgICAgICAgIDwvdGFibGU+XG4gICAgICAgICAgICA8L2Rpdj5cbiAgICAgICAgICApIDogKFxuICAgICAgICAgICAgPFRleHQgc3R5bGU9e3sgY29sb3I6IEMudGV4dERpbSwgdGV4dEFsaWduOiAnY2VudGVyJywgcGFkZGluZzogJzIwcHggMCcgfX0+Tm8gcmVjZW50IHVzZXJzLjwvVGV4dD5cbiAgICAgICAgICApfVxuICAgICAgICA8L0JveD5cblxuICAgICAgICB7LyogUmVjZW50IE1vZHMgKi99XG4gICAgICAgIDxCb3ggc3R5bGU9e3sgLi4uY2FyZFN0eWxlKCksIGZsZXg6ICcxIDEgMzIwcHgnLCBtaW5XaWR0aDogMCwgd2lkdGg6ICcxMDAlJyB9fT5cbiAgICAgICAgICA8ZGl2IHN0eWxlPXt7IGRpc3BsYXk6ICdmbGV4JywgYWxpZ25JdGVtczogJ2NlbnRlcicsIGdhcDogJzhweCcsIG1hcmdpbkJvdHRvbTogJzE4cHgnIH19PlxuICAgICAgICAgICAgPEljb24gaWNvbj1cIlBhY2thZ2VcIiBjb2xvcj17Qy5nb2xkfSAvPlxuICAgICAgICAgICAgPEg1IHN0eWxlPXt7IGNvbG9yOiBDLnRleHQsIG1hcmdpbjogMCwgZm9udEZhbWlseTogXCInUG9wcGlucycsIHNhbnMtc2VyaWZcIiB9fT5SZWNlbnQgTW9kczwvSDU+XG4gICAgICAgICAgICA8YSBocmVmPVwiL2FkbWluL3Jlc291cmNlcy9GaWxlXCIgc3R5bGU9e3sgbWFyZ2luTGVmdDogJ2F1dG8nLCBjb2xvcjogQy5nb2xkLCBmb250U2l6ZTogJzEycHgnLCB0ZXh0RGVjb3JhdGlvbjogJ25vbmUnLCBmb250V2VpZ2h0OiA2MDAsIGZvbnRGYW1pbHk6IFwiJ1BvcHBpbnMnLCBzYW5zLXNlcmlmXCIgfX0+VmlldyBBbGwg4oaSPC9hPlxuICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgIHtyZWNlbnRNb2RzLmxlbmd0aCA+IDAgPyAoXG4gICAgICAgICAgICA8ZGl2IHN0eWxlPXt7IG92ZXJmbG93WDogJ2F1dG8nLCB3aWR0aDogJzEwMCUnLCBXZWJraXRPdmVyZmxvd1Njcm9sbGluZzogJ3RvdWNoJyB9fT5cbiAgICAgICAgICAgICAgPHRhYmxlIHN0eWxlPXt7IHdpZHRoOiAnMTAwJScsIGJvcmRlckNvbGxhcHNlOiAnY29sbGFwc2UnLCBtaW5XaWR0aDogJzMwMHB4JyB9fT5cbiAgICAgICAgICAgICAgICA8dGhlYWQ+XG4gICAgICAgICAgICAgICAgICA8dHIgc3R5bGU9e3sgYm9yZGVyQm90dG9tOiBgMXB4IHNvbGlkICR7Qy5ib3JkZXJ9YCB9fT5cbiAgICAgICAgICAgICAgICAgICAgPHRoIHN0eWxlPXt7IHRleHRBbGlnbjogJ2xlZnQnLCBwYWRkaW5nOiAnOHB4IDAnLCBjb2xvcjogJyM5NGEzYjgnLCBmb250U2l6ZTogJzExcHgnLCB0ZXh0VHJhbnNmb3JtOiAndXBwZXJjYXNlJywgbGV0dGVyU3BhY2luZzogJzAuMDZlbScsIGZvbnRXZWlnaHQ6IDYwMCB9fT5OYW1lPC90aD5cbiAgICAgICAgICAgICAgICAgICAgPHRoIHN0eWxlPXt7IHRleHRBbGlnbjogJ2xlZnQnLCBwYWRkaW5nOiAnOHB4IDAnLCBjb2xvcjogJyM5NGEzYjgnLCBmb250U2l6ZTogJzExcHgnLCB0ZXh0VHJhbnNmb3JtOiAndXBwZXJjYXNlJywgbGV0dGVyU3BhY2luZzogJzAuMDZlbScsIGZvbnRXZWlnaHQ6IDYwMCB9fT5QbGF0Zm9ybTwvdGg+XG4gICAgICAgICAgICAgICAgICAgIDx0aCBzdHlsZT17eyB0ZXh0QWxpZ246ICdsZWZ0JywgcGFkZGluZzogJzhweCAwJywgY29sb3I6ICcjOTRhM2I4JywgZm9udFNpemU6ICcxMXB4JywgdGV4dFRyYW5zZm9ybTogJ3VwcGVyY2FzZScsIGxldHRlclNwYWNpbmc6ICcwLjA2ZW0nLCBmb250V2VpZ2h0OiA2MDAgfX0+U3RhdHVzPC90aD5cbiAgICAgICAgICAgICAgICAgICAgPHRoIHN0eWxlPXt7IHRleHRBbGlnbjogJ3JpZ2h0JywgcGFkZGluZzogJzhweCAwJywgY29sb3I6ICcjOTRhM2I4JywgZm9udFNpemU6ICcxMXB4JywgdGV4dFRyYW5zZm9ybTogJ3VwcGVyY2FzZScsIGxldHRlclNwYWNpbmc6ICcwLjA2ZW0nLCBmb250V2VpZ2h0OiA2MDAgfX0+QWRkZWQ8L3RoPlxuICAgICAgICAgICAgICAgICAgPC90cj5cbiAgICAgICAgICAgICAgICA8L3RoZWFkPlxuICAgICAgICAgICAgICAgIDx0Ym9keT5cbiAgICAgICAgICAgICAgICAgIHtyZWNlbnRNb2RzLm1hcCgobSwgaSkgPT4gKFxuICAgICAgICAgICAgICAgICAgICA8dHIga2V5PXtpfSBzdHlsZT17eyBib3JkZXJCb3R0b206IGAxcHggc29saWQgJHtDLmJvcmRlcn1gIH19PlxuICAgICAgICAgICAgICAgICAgICAgIDx0ZCBzdHlsZT17eyBwYWRkaW5nOiAnMTBweCAwJywgY29sb3I6IEMudGV4dCwgZm9udFNpemU6ICcxM3B4JywgZm9udFdlaWdodDogNTAwLCBtYXhXaWR0aDogJzE4MHB4Jywgb3ZlcmZsb3c6ICdoaWRkZW4nLCB0ZXh0T3ZlcmZsb3c6ICdlbGxpcHNpcycsIHdoaXRlU3BhY2U6ICdub3dyYXAnIH19PnttLm5hbWV9PC90ZD5cbiAgICAgICAgICAgICAgICAgICAgICA8dGQgc3R5bGU9e3sgcGFkZGluZzogJzEwcHggMCcgfX0+XG4gICAgICAgICAgICAgICAgICAgICAgICA8c3BhbiBzdHlsZT17eyBmb250U2l6ZTogJzExcHgnLCBwYWRkaW5nOiAnM3B4IDhweCcsIGJvcmRlclJhZGl1czogJzZweCcsIGJhY2tncm91bmRDb2xvcjogYCR7Qy5ibHVlfTIwYCwgY29sb3I6IEMuYmx1ZSwgZm9udFdlaWdodDogNjAwLCB0ZXh0VHJhbnNmb3JtOiAndXBwZXJjYXNlJyB9fT57bS5jYXRlZ29yeSB8fCAn4oCUJ308L3NwYW4+XG4gICAgICAgICAgICAgICAgICAgICAgPC90ZD5cbiAgICAgICAgICAgICAgICAgICAgICA8dGQgc3R5bGU9e3sgcGFkZGluZzogJzEwcHggMCcgfX0+XG4gICAgICAgICAgICAgICAgICAgICAgICA8c3BhbiBzdHlsZT17eyBmb250U2l6ZTogJzExcHgnLCBwYWRkaW5nOiAnM3B4IDhweCcsIGJvcmRlclJhZGl1czogJzZweCcsIGJhY2tncm91bmRDb2xvcjogYCR7c3RhdHVzQ29sb3IobS5zdGF0dXMpfTIwYCwgY29sb3I6IHN0YXR1c0NvbG9yKG0uc3RhdHVzKSwgZm9udFdlaWdodDogNjAwLCB0ZXh0VHJhbnNmb3JtOiAnY2FwaXRhbGl6ZScgfX0+e20uc3RhdHVzIHx8ICfigJQnfTwvc3Bhbj5cbiAgICAgICAgICAgICAgICAgICAgICA8L3RkPlxuICAgICAgICAgICAgICAgICAgICAgIDx0ZCBzdHlsZT17eyBwYWRkaW5nOiAnMTBweCAwJywgY29sb3I6IEMudGV4dE11dGVkLCBmb250U2l6ZTogJzEycHgnLCB0ZXh0QWxpZ246ICdyaWdodCcgfX0+e2ZtdERhdGUobS5kYXRlKX08L3RkPlxuICAgICAgICAgICAgICAgICAgICA8L3RyPlxuICAgICAgICAgICAgICAgICAgKSl9XG4gICAgICAgICAgICAgICAgPC90Ym9keT5cbiAgICAgICAgICAgICAgPC90YWJsZT5cbiAgICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgICkgOiAoXG4gICAgICAgICAgICA8VGV4dCBzdHlsZT17eyBjb2xvcjogQy50ZXh0RGltLCB0ZXh0QWxpZ246ICdjZW50ZXInLCBwYWRkaW5nOiAnMjBweCAwJyB9fT5ObyByZWNlbnQgbW9kcy48L1RleHQ+XG4gICAgICAgICAgKX1cbiAgICAgICAgPC9Cb3g+XG4gICAgICA8L2Rpdj5cblxuICAgICAgey8qIOKVkOKVkOKVkCBGT09URVIg4pWQ4pWQ4pWQICovfVxuICAgICAgPGRpdiBzdHlsZT17eyBkaXNwbGF5OiAnZmxleCcsIGZsZXhXcmFwOiAnd3JhcCcsIGp1c3RpZnlDb250ZW50OiAnc3BhY2UtYmV0d2VlbicsIGFsaWduSXRlbXM6ICdjZW50ZXInLCBnYXA6ICcxNHB4JywgcGFkZGluZ1RvcDogJzIwcHgnLCBib3JkZXJUb3A6IGAxcHggc29saWQgJHtDLmJvcmRlcn1gIH19PlxuICAgICAgICA8YSBocmVmPVwiL2FkbWluXCIgc3R5bGU9e3sgdGV4dERlY29yYXRpb246ICdub25lJyB9fT5cbiAgICAgICAgICA8VGV4dCBzdHlsZT17eyBjb2xvcjogJyNmZmZmZmYnLCBmb250U2l6ZTogJzEzcHgnLCBjdXJzb3I6ICdwb2ludGVyJywgZm9udEZhbWlseTogXCInUG9wcGlucycsIHNhbnMtc2VyaWZcIiB9fT5cbiAgICAgICAgICAgIDxzcGFuIHN0eWxlPXt7IGNvbG9yOiBDLmdvbGQsIGZvbnRXZWlnaHQ6IDcwMCB9fT5HUEw8L3NwYW4+IDxzcGFuIHN0eWxlPXt7IGNvbG9yOiAnI2ZmZmZmZicsIGZvbnRXZWlnaHQ6IDYwMCB9fT5Nb2RzPC9zcGFuPiDigKIgQWRtaW4gUGFuZWwgdjIuNVxuICAgICAgICAgIDwvVGV4dD5cbiAgICAgICAgPC9hPlxuICAgICAgICA8ZGl2IHN0eWxlPXt7IGRpc3BsYXk6ICdmbGV4JywgZmxleFdyYXA6ICd3cmFwJywgZ2FwOiAnOHB4JyB9fT5cbiAgICAgICAgICA8YSBocmVmPVwiL2FkbWluL3Jlc291cmNlcy9Vc2VyXCIgc3R5bGU9e3sgY29sb3I6ICcjZmZmZmZmJywgYmFja2dyb3VuZENvbG9yOiAncmdiYSgyNTUsMjU1LDI1NSwwLjA2KScsIGJvcmRlcjogJzFweCBzb2xpZCByZ2JhKDI1NSwyNTUsMjU1LDAuMSknLCBwYWRkaW5nOiAnNXB4IDEycHgnLCBib3JkZXJSYWRpdXM6ICc4cHgnLCBmb250U2l6ZTogJzEycHgnLCB0ZXh0RGVjb3JhdGlvbjogJ25vbmUnLCBmb250V2VpZ2h0OiA1MDAsIGZvbnRGYW1pbHk6IFwiJ1BvcHBpbnMnLCBzYW5zLXNlcmlmXCIgfX0+VXNlcnM8L2E+XG4gICAgICAgICAgPGEgaHJlZj1cIi9hZG1pbi9yZXNvdXJjZXMvRmlsZVwiIHN0eWxlPXt7IGNvbG9yOiAnI2ZmZmZmZicsIGJhY2tncm91bmRDb2xvcjogJ3JnYmEoMjU1LDI1NSwyNTUsMC4wNiknLCBib3JkZXI6ICcxcHggc29saWQgcmdiYSgyNTUsMjU1LDI1NSwwLjEpJywgcGFkZGluZzogJzVweCAxMnB4JywgYm9yZGVyUmFkaXVzOiAnOHB4JywgZm9udFNpemU6ICcxMnB4JywgdGV4dERlY29yYXRpb246ICdub25lJywgZm9udFdlaWdodDogNTAwLCBmb250RmFtaWx5OiBcIidQb3BwaW5zJywgc2Fucy1zZXJpZlwiIH19Pk1vZHM8L2E+XG4gICAgICAgICAgPGEgaHJlZj1cIi9hZG1pbi9yZXNvdXJjZXMvUmVwb3J0XCIgc3R5bGU9e3sgY29sb3I6ICcjZmZmZmZmJywgYmFja2dyb3VuZENvbG9yOiAncmdiYSgyNTUsMjU1LDI1NSwwLjA2KScsIGJvcmRlcjogJzFweCBzb2xpZCByZ2JhKDI1NSwyNTUsMjU1LDAuMSknLCBwYWRkaW5nOiAnNXB4IDEycHgnLCBib3JkZXJSYWRpdXM6ICc4cHgnLCBmb250U2l6ZTogJzEycHgnLCB0ZXh0RGVjb3JhdGlvbjogJ25vbmUnLCBmb250V2VpZ2h0OiA1MDAsIGZvbnRGYW1pbHk6IFwiJ1BvcHBpbnMnLCBzYW5zLXNlcmlmXCIgfX0+UmVwb3J0czwvYT5cbiAgICAgICAgICA8YSBocmVmPVwiL2FkbWluL3Jlc291cmNlcy9TdXBwb3J0VGlja2V0XCIgc3R5bGU9e3sgY29sb3I6ICcjZmZmZmZmJywgYmFja2dyb3VuZENvbG9yOiAncmdiYSgyNTUsMjU1LDI1NSwwLjA2KScsIGJvcmRlcjogJzFweCBzb2xpZCByZ2JhKDI1NSwyNTUsMjU1LDAuMSknLCBwYWRkaW5nOiAnNXB4IDEycHgnLCBib3JkZXJSYWRpdXM6ICc4cHgnLCBmb250U2l6ZTogJzEycHgnLCB0ZXh0RGVjb3JhdGlvbjogJ25vbmUnLCBmb250V2VpZ2h0OiA1MDAsIGZvbnRGYW1pbHk6IFwiJ1BvcHBpbnMnLCBzYW5zLXNlcmlmXCIgfX0+VGlja2V0czwvYT5cbiAgICAgICAgICA8YSBocmVmPVwiL2FkbWluL211c2ljXCIgc3R5bGU9e3sgY29sb3I6ICcjZmZmZmZmJywgYmFja2dyb3VuZENvbG9yOiAncmdiYSgyNTUsMjU1LDI1NSwwLjA2KScsIGJvcmRlcjogJzFweCBzb2xpZCByZ2JhKDI1NSwyNTUsMjU1LDAuMSknLCBwYWRkaW5nOiAnNXB4IDEycHgnLCBib3JkZXJSYWRpdXM6ICc4cHgnLCBmb250U2l6ZTogJzEycHgnLCB0ZXh0RGVjb3JhdGlvbjogJ25vbmUnLCBmb250V2VpZ2h0OiA1MDAsIGZvbnRGYW1pbHk6IFwiJ1BvcHBpbnMnLCBzYW5zLXNlcmlmXCIgfX0+TXVzaWM8L2E+XG4gICAgICAgIDwvZGl2PlxuICAgICAgPC9kaXY+XG4gICAgPC9kaXY+XG4gICk7XG59O1xuXG5leHBvcnQgZGVmYXVsdCBDdXN0b21EYXNoYm9hcmQ7XG4iLCJpbXBvcnQgUmVhY3QgZnJvbSAncmVhY3QnO1xuaW1wb3J0IHsgQm94LCBJY29uIH0gZnJvbSAnQGFkbWluanMvZGVzaWduLXN5c3RlbSc7XG5cbmNvbnN0IFNpZGViYXJCcmFuZGluZyA9ICgpID0+IHtcbiAgcmV0dXJuIChcbiAgICA8Qm94IFxuICAgICAgZmxleCBcbiAgICAgIGZsZXhEaXJlY3Rpb249XCJjb2x1bW5cIlxuICAgICAgYWxpZ25JdGVtcz1cImNlbnRlclwiIFxuICAgICAganVzdGlmeUNvbnRlbnQ9XCJjZW50ZXJcIiBcbiAgICAgIHA9XCJsZ1wiIFxuICAgICAgc3R5bGU9e3sgXG4gICAgICAgIGJvcmRlckJvdHRvbTogJzFweCBzb2xpZCAjMmEyYTJhJywgXG4gICAgICAgIGJhY2tncm91bmRDb2xvcjogJyMwYTBhMGEnLCBcbiAgICAgICAgcGFkZGluZzogJzIwcHggMTZweCcsXG4gICAgICAgIHBvc2l0aW9uOiAncmVsYXRpdmUnLFxuICAgICAgICBvdmVyZmxvdzogJ2hpZGRlbidcbiAgICAgIH19XG4gICAgPlxuICAgICAgey8qIFN1YnRsZSBnb2xkIGdsb3cgdW5kZXJsaW5lICovfVxuICAgICAgPGRpdiBzdHlsZT17e1xuICAgICAgICBwb3NpdGlvbjogJ2Fic29sdXRlJyxcbiAgICAgICAgYm90dG9tOiAwLFxuICAgICAgICBsZWZ0OiAnNTAlJyxcbiAgICAgICAgdHJhbnNmb3JtOiAndHJhbnNsYXRlWCgtNTAlKScsXG4gICAgICAgIHdpZHRoOiAnNjAlJyxcbiAgICAgICAgaGVpZ2h0OiAnMXB4JyxcbiAgICAgICAgYmFja2dyb3VuZDogJ2xpbmVhci1ncmFkaWVudCg5MGRlZywgdHJhbnNwYXJlbnQsIHJnYmEoMjU1LDIxNSwwLDAuNSksIHRyYW5zcGFyZW50KSdcbiAgICAgIH19IC8+XG5cbiAgICAgIHsvKiBNYWluIExvZ28gJiBUaXRsZSBMaW5rICovfVxuICAgICAgPGEgXG4gICAgICAgIGhyZWY9XCIvYWRtaW5cIiBcbiAgICAgICAgc3R5bGU9e3sgXG4gICAgICAgICAgdGV4dERlY29yYXRpb246ICdub25lJywgXG4gICAgICAgICAgZGlzcGxheTogJ2ZsZXgnLCBcbiAgICAgICAgICBhbGlnbkl0ZW1zOiAnY2VudGVyJywgXG4gICAgICAgICAgZ2FwOiAnMTBweCcsXG4gICAgICAgICAgY3Vyc29yOiAncG9pbnRlcicsXG4gICAgICAgICAgdHJhbnNpdGlvbjogJ29wYWNpdHkgMC4ycyBlYXNlJ1xuICAgICAgICB9fVxuICAgICAgICBvbk1vdXNlRW50ZXI9eyhlKSA9PiB7IGUuY3VycmVudFRhcmdldC5zdHlsZS5vcGFjaXR5ID0gJzAuODUnOyB9fVxuICAgICAgICBvbk1vdXNlTGVhdmU9eyhlKSA9PiB7IGUuY3VycmVudFRhcmdldC5zdHlsZS5vcGFjaXR5ID0gJzEnOyB9fVxuICAgICAgPlxuICAgICAgICA8aW1nIFxuICAgICAgICAgIHNyYz1cIi9pbWFnZXMvdGVhbS1sb2dvLnBuZ1wiIFxuICAgICAgICAgIGFsdD1cIkxvZ29cIiBcbiAgICAgICAgICBzdHlsZT17eyBoZWlnaHQ6ICczMnB4Jywgd2lkdGg6ICczMnB4Jywgb2JqZWN0Rml0OiAnY292ZXInLCBib3JkZXJSYWRpdXM6ICc2cHgnLCBmaWx0ZXI6ICdkcm9wLXNoYWRvdygwIDAgNnB4IHJnYmEoMjU1LDIxNSwwLDAuMykpJyB9fSBcbiAgICAgICAgICBvbkVycm9yPXsoZSkgPT4gZS50YXJnZXQuc3R5bGUuZGlzcGxheSA9ICdub25lJ31cbiAgICAgICAgLz5cbiAgICAgICAgPGRpdiBzdHlsZT17eyBmb250U2l6ZTogJzIycHgnLCBmb250V2VpZ2h0OiAnYm9sZCcsIGZvbnRGYW1pbHk6IFwiJ1BvcHBpbnMnLCBzYW5zLXNlcmlmXCIsIGRpc3BsYXk6ICdmbGV4JywgYWxpZ25JdGVtczogJ2Jhc2VsaW5lJywgZ2FwOiAnNHB4JyB9fT5cbiAgICAgICAgICA8c3BhbiBzdHlsZT17eyBjb2xvcjogJyNGRkQ3MDAnLCB0ZXh0U2hhZG93OiAnMCAwIDEycHggcmdiYSgyNTUsIDIxNSwgMCwgMC40KScgfX0+R1BMPC9zcGFuPlxuICAgICAgICAgIDxzcGFuIHN0eWxlPXt7IGNvbG9yOiAnI2MwYzBjMCcsIHRleHRTaGFkb3c6ICcwIDAgMTJweCByZ2JhKDE5MiwgMTkyLCAxOTIsIDAuNSknIH19Pk1vZHM8L3NwYW4+XG4gICAgICAgICAgPHNwYW4gc3R5bGU9e3sgZm9udFNpemU6ICc5cHgnLCBjb2xvcjogJyM1NTUnLCBmb250V2VpZ2h0OiA2MDAsIG1hcmdpbkxlZnQ6ICc2cHgnLCBsZXR0ZXJTcGFjaW5nOiAnMC4wNWVtJyB9fT52Mi41PC9zcGFuPlxuICAgICAgICA8L2Rpdj5cbiAgICAgIDwvYT5cblxuICAgICAgey8qIFF1aWNrIERhc2hib2FyZCBTaG9ydGN1dCBCdXR0b24gKi99XG4gICAgICA8YSBcbiAgICAgICAgaHJlZj1cIi9hZG1pblwiIFxuICAgICAgICBzdHlsZT17e1xuICAgICAgICAgIGRpc3BsYXk6ICdmbGV4JyxcbiAgICAgICAgICBhbGlnbkl0ZW1zOiAnY2VudGVyJyxcbiAgICAgICAgICBqdXN0aWZ5Q29udGVudDogJ2NlbnRlcicsXG4gICAgICAgICAgZ2FwOiAnOHB4JyxcbiAgICAgICAgICBtYXJnaW5Ub3A6ICcxMnB4JyxcbiAgICAgICAgICBwYWRkaW5nOiAnNnB4IDE2cHgnLFxuICAgICAgICAgIHdpZHRoOiAnODUlJyxcbiAgICAgICAgICBib3JkZXJSYWRpdXM6ICc4cHgnLFxuICAgICAgICAgIGJhY2tncm91bmRDb2xvcjogJ3JnYmEoMjU1LCAyMTUsIDAsIDAuMDgpJyxcbiAgICAgICAgICBib3JkZXI6ICcxcHggc29saWQgcmdiYSgyNTUsIDIxNSwgMCwgMC4yNSknLFxuICAgICAgICAgIGNvbG9yOiAnI0ZGRDcwMCcsXG4gICAgICAgICAgdGV4dERlY29yYXRpb246ICdub25lJyxcbiAgICAgICAgICBmb250U2l6ZTogJzEycHgnLFxuICAgICAgICAgIGZvbnRXZWlnaHQ6IDcwMCxcbiAgICAgICAgICBsZXR0ZXJTcGFjaW5nOiAnMC4wNGVtJyxcbiAgICAgICAgICB0ZXh0VHJhbnNmb3JtOiAndXBwZXJjYXNlJyxcbiAgICAgICAgICB0cmFuc2l0aW9uOiAnYWxsIDAuMnMgZWFzZScsXG4gICAgICAgICAgY3Vyc29yOiAncG9pbnRlcidcbiAgICAgICAgfX1cbiAgICAgICAgb25Nb3VzZUVudGVyPXsoZSkgPT4geyBcbiAgICAgICAgICBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuYmFja2dyb3VuZENvbG9yID0gJ3JnYmEoMjU1LCAyMTUsIDAsIDAuMiknOyBcbiAgICAgICAgICBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuYm94U2hhZG93ID0gJzAgMCAxNHB4IHJnYmEoMjU1LDIxNSwwLDAuMyknOyBcbiAgICAgICAgfX1cbiAgICAgICAgb25Nb3VzZUxlYXZlPXsoZSkgPT4geyBcbiAgICAgICAgICBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuYmFja2dyb3VuZENvbG9yID0gJ3JnYmEoMjU1LCAyMTUsIDAsIDAuMDgpJzsgXG4gICAgICAgICAgZS5jdXJyZW50VGFyZ2V0LnN0eWxlLmJveFNoYWRvdyA9ICdub25lJzsgXG4gICAgICAgIH19XG4gICAgICA+XG4gICAgICAgIDxJY29uIGljb249XCJIb21lXCIgc2l6ZT17MTN9IGNvbG9yPVwiI0ZGRDcwMFwiIC8+XG4gICAgICAgIDxzcGFuPkRhc2hib2FyZDwvc3Bhbj5cbiAgICAgIDwvYT5cbiAgICA8L0JveD5cbiAgKTtcbn07XG5cbmV4cG9ydCBkZWZhdWx0IFNpZGViYXJCcmFuZGluZztcbiIsImltcG9ydCBSZWFjdCwgeyB1c2VFZmZlY3QgfSBmcm9tICdyZWFjdCc7XG5pbXBvcnQgeyBCb3gsIFRleHQsIExvYWRlciwgQnV0dG9uLCBJY29uIH0gZnJvbSAnQGFkbWluanMvZGVzaWduLXN5c3RlbSc7XG5pbXBvcnQgeyB1c2VOb3RpY2UgfSBmcm9tICdhZG1pbmpzJztcblxuY29uc3QgQWN0aW9uUmVkaXJlY3QgPSAocHJvcHMpID0+IHtcbiAgICBjb25zdCB7IHJlY29yZCwgYWN0aW9uIH0gPSBwcm9wcztcbiAgICBjb25zdCBzZW5kTm90aWNlID0gdXNlTm90aWNlKCk7XG4gICAgbGV0IHVybCA9IHJlY29yZD8ucGFyYW1zPy5yZWRpcmVjdFVybDtcblxuICAgIGlmICghdXJsICYmIHJlY29yZCAmJiByZWNvcmQucGFyYW1zKSB7XG4gICAgICAgIGNvbnN0IGFjdGlvbk5hbWUgPSBhY3Rpb24/Lm5hbWU7XG4gICAgICAgIGNvbnN0IHJlY0lkID0gcmVjb3JkLnBhcmFtcy5faWQgfHwgcmVjb3JkLmlkO1xuICAgICAgICBjb25zdCBpc1ZhciA9IHJlY29yZC5wYXJhbXMuaXNWYXJpYW50ID09PSB0cnVlIHx8IHJlY29yZC5wYXJhbXMuaXNWYXJpYW50ID09PSAndHJ1ZSc7XG4gICAgICAgIGNvbnN0IG1hc3RlcklkID0gcmVjb3JkLnBhcmFtcy5tYXN0ZXJGaWxlO1xuXG4gICAgICAgIGlmIChhY3Rpb25OYW1lID09PSAndmlld1ZhcmlhbnRzJyB8fCAoIWFjdGlvbk5hbWUgJiYgKGlzVmFyIHx8IG1hc3RlcklkKSkpIHtcbiAgICAgICAgICAgIGlmIChpc1ZhciAmJiBtYXN0ZXJJZCkge1xuICAgICAgICAgICAgICAgIHVybCA9IGAvYWRtaW4vcmVzb3VyY2VzL0ZpbGUvcmVjb3Jkcy8ke21hc3RlcklkfS9zaG93YDtcbiAgICAgICAgICAgIH0gZWxzZSBpZiAocmVjSWQpIHtcbiAgICAgICAgICAgICAgICB1cmwgPSBgL2FkbWluL3Jlc291cmNlcy9GaWxlP2ZpbHRlcnMubWFzdGVyRmlsZT0ke3JlY0lkfWA7XG4gICAgICAgICAgICB9XG4gICAgICAgIH0gZWxzZSBpZiAoYWN0aW9uTmFtZSA9PT0gJ3ZpZXdPblNpdGUnICYmIHJlY0lkKSB7XG4gICAgICAgICAgICB1cmwgPSBgL21vZHMvJHtyZWNJZH1gO1xuICAgICAgICB9IGVsc2UgaWYgKGFjdGlvbk5hbWUgPT09ICd2aWV3VmlydXNUb3RhbCcpIHtcbiAgICAgICAgICAgIGNvbnN0IHZ0SGFzaCA9IHJlY29yZC5wYXJhbXMudmlydXNUb3RhbElkIHx8ICcnO1xuICAgICAgICAgICAgY29uc3QgdnRBbmFseXNpcyA9IHJlY29yZC5wYXJhbXMudmlydXNUb3RhbEFuYWx5c2lzSWQgfHwgJyc7XG4gICAgICAgICAgICBjb25zdCBleHRVcmwgPSByZWNvcmQucGFyYW1zLmV4dGVybmFsRG93bmxvYWRVcmwgfHwgcmVjb3JkLnBhcmFtcy5kaXJlY3REb3dubG9hZFVybCB8fCAnJztcbiAgICAgICAgICAgIGNvbnN0IGlzVXJsID0gQm9vbGVhbih2dEhhc2guc3RhcnRzV2l0aCgndS0nKSB8fCB2dEFuYWx5c2lzLnN0YXJ0c1dpdGgoJ3UtJykgfHwgZXh0VXJsIHx8IHJlY29yZC5wYXJhbXMuZmlsZUtleSA9PT0gJ2V4dGVybmFsLWxpbmsnKTtcbiAgICAgICAgICAgIGlmICh2dEhhc2guc3RhcnRzV2l0aCgndS0nKSB8fCB2dEFuYWx5c2lzLnN0YXJ0c1dpdGgoJ3UtJykpIHtcbiAgICAgICAgICAgICAgICBjb25zdCByYXcgPSB2dEhhc2guc3RhcnRzV2l0aCgndS0nKSA/IHZ0SGFzaCA6IHZ0QW5hbHlzaXM7XG4gICAgICAgICAgICAgICAgY29uc3QgY2xlYW4gPSAocmF3Lmxhc3RJbmRleE9mKCctJykgPiAyKSA/IHJhdy5zbGljZSgyLCByYXcubGFzdEluZGV4T2YoJy0nKSkgOiByYXcuc2xpY2UoMik7XG4gICAgICAgICAgICAgICAgdXJsID0gYGh0dHBzOi8vd3d3LnZpcnVzdG90YWwuY29tL2d1aS91cmwvJHtlbmNvZGVVUklDb21wb25lbnQoY2xlYW4pfWA7XG4gICAgICAgICAgICB9IGVsc2UgaWYgKGlzVXJsICYmIGV4dFVybCkge1xuICAgICAgICAgICAgICAgIHRyeSB7XG4gICAgICAgICAgICAgICAgICAgIGNvbnN0IGI2NCA9IHdpbmRvdy5idG9hKHVuZXNjYXBlKGVuY29kZVVSSUNvbXBvbmVudChleHRVcmwudHJpbSgpKSkpLnJlcGxhY2UoLz0rJC8sICcnKTtcbiAgICAgICAgICAgICAgICAgICAgdXJsID0gYGh0dHBzOi8vd3d3LnZpcnVzdG90YWwuY29tL2d1aS91cmwvJHtlbmNvZGVVUklDb21wb25lbnQoYjY0KX1gO1xuICAgICAgICAgICAgICAgIH0gY2F0Y2ggKGUpIHtcbiAgICAgICAgICAgICAgICAgICAgdXJsID0gdnRIYXNoID8gYGh0dHBzOi8vd3d3LnZpcnVzdG90YWwuY29tL2d1aS91cmwvJHtlbmNvZGVVUklDb21wb25lbnQodnRIYXNoKX1gIDogJ2h0dHBzOi8vd3d3LnZpcnVzdG90YWwuY29tLyc7XG4gICAgICAgICAgICAgICAgfVxuICAgICAgICAgICAgfSBlbHNlIGlmIChpc1VybCAmJiB2dEhhc2gpIHtcbiAgICAgICAgICAgICAgICB1cmwgPSBgaHR0cHM6Ly93d3cudmlydXN0b3RhbC5jb20vZ3VpL3VybC8ke2VuY29kZVVSSUNvbXBvbmVudCh2dEhhc2gpfWA7XG4gICAgICAgICAgICB9IGVsc2UgaWYgKHZ0SGFzaC5sZW5ndGggPT09IDY0KSB7XG4gICAgICAgICAgICAgICAgdXJsID0gYGh0dHBzOi8vd3d3LnZpcnVzdG90YWwuY29tL2d1aS9maWxlLyR7dnRIYXNofWA7XG4gICAgICAgICAgICB9IGVsc2UgaWYgKHZ0QW5hbHlzaXMpIHtcbiAgICAgICAgICAgICAgICB1cmwgPSBgaHR0cHM6Ly93d3cudmlydXN0b3RhbC5jb20vZ3VpL2ZpbGUtYW5hbHlzaXMvJHt2dEFuYWx5c2lzfWA7XG4gICAgICAgICAgICB9IGVsc2UgaWYgKHZ0SGFzaCkge1xuICAgICAgICAgICAgICAgIHVybCA9IGBodHRwczovL3d3dy52aXJ1c3RvdGFsLmNvbS9ndWkvZmlsZS1hbmFseXNpcy8ke3Z0SGFzaH1gO1xuICAgICAgICAgICAgfSBlbHNlIHtcbiAgICAgICAgICAgICAgICB1cmwgPSBgaHR0cHM6Ly93d3cudmlydXN0b3RhbC5jb20vYDtcbiAgICAgICAgICAgIH1cbiAgICAgICAgfVxuICAgIH1cblxuICAgIHVzZUVmZmVjdCgoKSA9PiB7XG4gICAgICAgIGlmICghdXJsKSB7XG4gICAgICAgICAgICBzZW5kTm90aWNlKHsgbWVzc2FnZTogJ0Vycm9yOiBObyByZWRpcmVjdCBVUkwgcHJvdmlkZWQuJywgdHlwZTogJ2Vycm9yJyB9KTtcbiAgICAgICAgICAgIHJldHVybjtcbiAgICAgICAgfVxuXG4gICAgICAgIC8vIEludGVybmFsIGFkbWluIG5hdmlnYXRpb246IFJlZGlyZWN0IGluIHRoZSBTQU1FIHRhYiBzbyB1c2VyIGlzIG5vdCBzdHVjayBvbiBzcGlubmVyXG4gICAgICAgIGlmICh1cmwuc3RhcnRzV2l0aCgnL2FkbWluJykpIHtcbiAgICAgICAgICAgIHdpbmRvdy5sb2NhdGlvbi5ocmVmID0gdXJsO1xuICAgICAgICB9IGVsc2Uge1xuICAgICAgICAgICAgLy8gRXh0ZXJuYWwgb3IgZnJvbnRlbmQgcm91dGU6IG9wZW4gaW4gbmV3IHRhYiwgYW5kIHJlc3RvcmUgcHJldmlvdXMgaGlzdG9yeSBpbiBhZG1pbiB0YWJcbiAgICAgICAgICAgIHdpbmRvdy5vcGVuKHVybCwgJ19ibGFuaycpO1xuICAgICAgICAgICAgc2V0VGltZW91dCgoKSA9PiB7XG4gICAgICAgICAgICAgICAgaWYgKHdpbmRvdy5oaXN0b3J5Lmxlbmd0aCA+IDEpIHtcbiAgICAgICAgICAgICAgICAgICAgd2luZG93Lmhpc3RvcnkuYmFjaygpO1xuICAgICAgICAgICAgICAgIH0gZWxzZSBpZiAocmVjb3JkPy5wYXJhbXM/Ll9pZCkge1xuICAgICAgICAgICAgICAgICAgICB3aW5kb3cubG9jYXRpb24uaHJlZiA9IGAvYWRtaW4vcmVzb3VyY2VzL0ZpbGUvcmVjb3Jkcy8ke3JlY29yZC5wYXJhbXMuX2lkfS9zaG93YDtcbiAgICAgICAgICAgICAgICB9XG4gICAgICAgICAgICB9LCA2MDApO1xuICAgICAgICB9XG4gICAgfSwgW3JlY29yZCwgdXJsXSk7XG5cbiAgICByZXR1cm4gKFxuICAgICAgICA8Qm94IGZsZXggZmxleERpcmVjdGlvbj1cImNvbHVtblwiIGFsaWduSXRlbXM9XCJjZW50ZXJcIiBqdXN0aWZ5Q29udGVudD1cImNlbnRlclwiIHA9XCJ4eGxcIj5cbiAgICAgICAgICAgIDxMb2FkZXIgLz5cbiAgICAgICAgICAgIDxUZXh0IG10PVwibGdcIiB2YXJpYW50PVwiaDRcIj5SZWRpcmVjdGluZy4uLjwvVGV4dD5cbiAgICAgICAgICAgIHt1cmwgJiYgKFxuICAgICAgICAgICAgICAgIDxCb3ggbXQ9XCJtZFwiPlxuICAgICAgICAgICAgICAgICAgICA8QnV0dG9uXG4gICAgICAgICAgICAgICAgICAgICAgICBzaXplPVwic21cIlxuICAgICAgICAgICAgICAgICAgICAgICAgdmFyaWFudD1cInByaW1hcnlcIlxuICAgICAgICAgICAgICAgICAgICAgICAgb25DbGljaz17KCkgPT4geyB3aW5kb3cubG9jYXRpb24uaHJlZiA9IHVybDsgfX1cbiAgICAgICAgICAgICAgICAgICAgICAgIHN0eWxlPXt7IGN1cnNvcjogJ3BvaW50ZXInIH19XG4gICAgICAgICAgICAgICAgICAgID5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxJY29uIGljb249XCJFeHRlcm5hbExpbmtcIiBzdHlsZT17eyBtYXJnaW5SaWdodDogJzZweCcgfX0gLz5cbiAgICAgICAgICAgICAgICAgICAgICAgIENsaWNrIGhlcmUgaWYgbm90IHJlZGlyZWN0ZWQgYXV0b21hdGljYWxseVxuICAgICAgICAgICAgICAgICAgICA8L0J1dHRvbj5cbiAgICAgICAgICAgICAgICA8L0JveD5cbiAgICAgICAgICAgICl9XG4gICAgICAgIDwvQm94PlxuICAgICk7XG59O1xuXG5leHBvcnQgZGVmYXVsdCBBY3Rpb25SZWRpcmVjdDtcbiIsImltcG9ydCBSZWFjdCwgeyB1c2VTdGF0ZSB9IGZyb20gJ3JlYWN0JztcbmltcG9ydCB7IEJveCwgVGV4dCwgQnV0dG9uLCBJY29uLCBCYWRnZSB9IGZyb20gJ0BhZG1pbmpzL2Rlc2lnbi1zeXN0ZW0nO1xuaW1wb3J0IHsgdXNlTm90aWNlIH0gZnJvbSAnYWRtaW5qcyc7XG5cbmNvbnN0IERvd25sb2FkSW5zcGVjdG9yID0gKHByb3BzKSA9PiB7XG4gICAgY29uc3QgeyByZWNvcmQgfSA9IHByb3BzO1xuICAgIGNvbnN0IHNlbmROb3RpY2UgPSB1c2VOb3RpY2UoKTtcbiAgICBjb25zdCBbY29waWVkLCBzZXRDb3BpZWRdID0gdXNlU3RhdGUoZmFsc2UpO1xuICAgIGNvbnN0IFt2ZXJpZnlpbmcsIHNldFZlcmlmeWluZ10gPSB1c2VTdGF0ZShmYWxzZSk7XG4gICAgY29uc3QgW3ZlcmlmaWNhdGlvblJlc3VsdCwgc2V0VmVyaWZpY2F0aW9uUmVzdWx0XSA9IHVzZVN0YXRlKG51bGwpO1xuICAgIGNvbnN0IFtzaG93RG93bmxvYWRDb25maXJtLCBzZXRTaG93RG93bmxvYWRDb25maXJtXSA9IHVzZVN0YXRlKGZhbHNlKTtcblxuICAgIGlmICghcmVjb3JkIHx8ICFyZWNvcmQucGFyYW1zKSB7XG4gICAgICAgIHJldHVybiAoXG4gICAgICAgICAgICA8Qm94IHA9XCJ4bFwiIHRleHRBbGlnbj1cImNlbnRlclwiPlxuICAgICAgICAgICAgICAgIDxUZXh0IHZhcmlhbnQ9XCJoNFwiPk5vIHJlY29yZCBkYXRhIGZvdW5kLjwvVGV4dD5cbiAgICAgICAgICAgIDwvQm94PlxuICAgICAgICApO1xuICAgIH1cblxuICAgIGNvbnN0IGZpbGVJZCA9IHJlY29yZC5wYXJhbXMuX2lkIHx8IHJlY29yZC5pZDtcbiAgICBjb25zdCBmaWxlTmFtZSA9IHJlY29yZC5wYXJhbXMubmFtZSB8fCAnTW9kIEZpbGUnO1xuICAgIGNvbnN0IGZpbGVWZXJzaW9uID0gcmVjb3JkLnBhcmFtcy52ZXJzaW9uIHx8ICcxLjAnO1xuICAgIGNvbnN0IGZpbGVTaXplID0gcmVjb3JkLnBhcmFtcy5maWxlU2l6ZSB8fCAnTi9BJztcbiAgICBjb25zdCBleHRlcm5hbFVybCA9IHJlY29yZC5wYXJhbXMuZXh0ZXJuYWxEb3dubG9hZFVybCB8fCAnJztcbiAgICBjb25zdCBmaWxlS2V5ID0gcmVjb3JkLnBhcmFtcy5maWxlS2V5IHx8ICcnO1xuICAgIGNvbnN0IGRpcmVjdFVybCA9IHJlY29yZC5wYXJhbXMuZGlyZWN0RG93bmxvYWRVcmwgfHwgJyc7XG4gICAgY29uc3QgaXNNdWx0aVBhcnQgPSByZWNvcmQucGFyYW1zLmlzTXVsdGlQYXJ0ID09PSB0cnVlIHx8IHJlY29yZC5wYXJhbXMuaXNNdWx0aVBhcnQgPT09ICd0cnVlJztcblxuICAgIC8vIFRoZSBwcmltYXJ5IHZhbGlkIGRvd25sb2FkIGVuZHBvaW50IGdlbmVyYXRlZCBieSB0aGUgc2VydmVyXG4gICAgY29uc3QgcHJpbWFyeURvd25sb2FkVXJsID0gYCR7d2luZG93LmxvY2F0aW9uLm9yaWdpbn0vZG93bmxvYWQtZmlsZS8ke2ZpbGVJZH1gO1xuXG4gICAgY29uc3QgaGFuZGxlQ29weSA9ICh1cmxUb0NvcHkpID0+IHtcbiAgICAgICAgaWYgKCF1cmxUb0NvcHkpIHJldHVybjtcbiAgICAgICAgbmF2aWdhdG9yLmNsaXBib2FyZC53cml0ZVRleHQodXJsVG9Db3B5KS50aGVuKCgpID0+IHtcbiAgICAgICAgICAgIHNldENvcGllZCh0cnVlKTtcbiAgICAgICAgICAgIHNlbmROb3RpY2UoeyBtZXNzYWdlOiAnRG93bmxvYWQgVVJMIGNvcGllZCB0byBjbGlwYm9hcmQhJywgdHlwZTogJ3N1Y2Nlc3MnIH0pO1xuICAgICAgICAgICAgc2V0VGltZW91dCgoKSA9PiBzZXRDb3BpZWQoZmFsc2UpLCAzMDAwKTtcbiAgICAgICAgfSkuY2F0Y2goKCkgPT4ge1xuICAgICAgICAgICAgc2VuZE5vdGljZSh7IG1lc3NhZ2U6ICdGYWlsZWQgdG8gY29weSBVUkwgdG8gY2xpcGJvYXJkLicsIHR5cGU6ICdlcnJvcicgfSk7XG4gICAgICAgIH0pO1xuICAgIH07XG5cbiAgICAvLyBTYWZlbHkgdGVzdC92ZXJpZnkgdGhlIGRvd25sb2FkIGVuZHBvaW50IHdpdGhvdXQgdHJpZ2dlcmluZyBicm93c2VyIGZpbGUgZG93bmxvYWRcbiAgICBjb25zdCBoYW5kbGVWZXJpZnlFbmRwb2ludCA9IGFzeW5jICgpID0+IHtcbiAgICAgICAgc2V0VmVyaWZ5aW5nKHRydWUpO1xuICAgICAgICBzZXRWZXJpZmljYXRpb25SZXN1bHQobnVsbCk7XG4gICAgICAgIHRyeSB7XG4gICAgICAgICAgICAvLyBVc2luZyBmZXRjaCB3aXRoIEhFQUQgb3IgYWJvcnQgY29udHJvbGxlciB0byBjaGVjayBzdGF0dXMgY29kZSB3aXRob3V0IGNvbnN1bWluZyBib2R5XG4gICAgICAgICAgICBjb25zdCBjb250cm9sbGVyID0gbmV3IEFib3J0Q29udHJvbGxlcigpO1xuICAgICAgICAgICAgY29uc3QgdGltZW91dElkID0gc2V0VGltZW91dCgoKSA9PiBjb250cm9sbGVyLmFib3J0KCksIDYwMDApO1xuICAgICAgICAgICAgXG4gICAgICAgICAgICBjb25zdCByZXNwb25zZSA9IGF3YWl0IGZldGNoKHByaW1hcnlEb3dubG9hZFVybCwge1xuICAgICAgICAgICAgICAgIG1ldGhvZDogJ0dFVCcsXG4gICAgICAgICAgICAgICAgc2lnbmFsOiBjb250cm9sbGVyLnNpZ25hbCxcbiAgICAgICAgICAgICAgICBoZWFkZXJzOiB7ICdSYW5nZSc6ICdieXRlcz0wLTAnIH0gLy8gT25seSByZXF1ZXN0IDEgYnl0ZSBzbyBmaWxlIGlzIG5ldmVyIGRvd25sb2FkZWRcbiAgICAgICAgICAgIH0pO1xuICAgICAgICAgICAgY2xlYXJUaW1lb3V0KHRpbWVvdXRJZCk7XG5cbiAgICAgICAgICAgIGNvbnN0IGlzT2sgPSByZXNwb25zZS5zdGF0dXMgPj0gMjAwICYmIHJlc3BvbnNlLnN0YXR1cyA8IDQwMDtcbiAgICAgICAgICAgIGNvbnN0IGNvbnRlbnRUeXBlID0gcmVzcG9uc2UuaGVhZGVycy5nZXQoJ2NvbnRlbnQtdHlwZScpIHx8ICdhcHBsaWNhdGlvbi9vY3RldC1zdHJlYW0nO1xuICAgICAgICAgICAgY29uc3QgY29udGVudExlbmd0aCA9IHJlc3BvbnNlLmhlYWRlcnMuZ2V0KCdjb250ZW50LWxlbmd0aCcpIHx8IGZpbGVTaXplO1xuXG4gICAgICAgICAgICBzZXRWZXJpZmljYXRpb25SZXN1bHQoe1xuICAgICAgICAgICAgICAgIHN0YXR1czogcmVzcG9uc2Uuc3RhdHVzLFxuICAgICAgICAgICAgICAgIHN0YXR1c1RleHQ6IHJlc3BvbnNlLnN0YXR1c1RleHQgfHwgKGlzT2sgPyAnT0snIDogJ0Vycm9yJyksXG4gICAgICAgICAgICAgICAgaXNPayxcbiAgICAgICAgICAgICAgICBjb250ZW50VHlwZSxcbiAgICAgICAgICAgICAgICBjb250ZW50TGVuZ3RoLFxuICAgICAgICAgICAgICAgIHRpbWVzdGFtcDogbmV3IERhdGUoKS50b0xvY2FsZVRpbWVTdHJpbmcoKVxuICAgICAgICAgICAgfSk7XG5cbiAgICAgICAgICAgIGlmIChpc09rKSB7XG4gICAgICAgICAgICAgICAgc2VuZE5vdGljZSh7IG1lc3NhZ2U6IGDinJMgRG93bmxvYWQgcm91dGUgdmVyaWZpZWQhIEhUVFAgJHtyZXNwb25zZS5zdGF0dXN9IChWYWxpZCAmIFJlYWNoYWJsZSlgLCB0eXBlOiAnc3VjY2VzcycgfSk7XG4gICAgICAgICAgICB9IGVsc2Uge1xuICAgICAgICAgICAgICAgIHNlbmROb3RpY2UoeyBtZXNzYWdlOiBg4pqg77iPIERvd25sb2FkIHJvdXRlIHJldHVybmVkIEhUVFAgJHtyZXNwb25zZS5zdGF0dXN9YCwgdHlwZTogJ2FsZXJ0JyB9KTtcbiAgICAgICAgICAgIH1cbiAgICAgICAgfSBjYXRjaCAoZXJyKSB7XG4gICAgICAgICAgICBzZXRWZXJpZmljYXRpb25SZXN1bHQoe1xuICAgICAgICAgICAgICAgIHN0YXR1czogJ0Vycm9yJyxcbiAgICAgICAgICAgICAgICBzdGF0dXNUZXh0OiBlcnIubmFtZSA9PT0gJ0Fib3J0RXJyb3InID8gJ1RpbWVvdXQgKFNlcnZlciByZXNwb25kaW5nIHNsb3dseSknIDogZXJyLm1lc3NhZ2UsXG4gICAgICAgICAgICAgICAgaXNPazogZmFsc2UsXG4gICAgICAgICAgICAgICAgdGltZXN0YW1wOiBuZXcgRGF0ZSgpLnRvTG9jYWxlVGltZVN0cmluZygpXG4gICAgICAgICAgICB9KTtcbiAgICAgICAgICAgIHNlbmROb3RpY2UoeyBtZXNzYWdlOiBgVmVyaWZpY2F0aW9uIGNoZWNrOiAke2Vyci5tZXNzYWdlfWAsIHR5cGU6ICdlcnJvcicgfSk7XG4gICAgICAgIH0gZmluYWxseSB7XG4gICAgICAgICAgICBzZXRWZXJpZnlpbmcoZmFsc2UpO1xuICAgICAgICB9XG4gICAgfTtcblxuICAgIGNvbnN0IGhhbmRsZUNvbmZpcm1Eb3dubG9hZCA9ICgpID0+IHtcbiAgICAgICAgc2V0U2hvd0Rvd25sb2FkQ29uZmlybShmYWxzZSk7XG4gICAgICAgIHNlbmROb3RpY2UoeyBtZXNzYWdlOiAnSW5pdGlhdGluZyBmaWxlIGRvd25sb2FkIHRvIHlvdXIgZGV2aWNlLi4uJywgdHlwZTogJ2luZm8nIH0pO1xuICAgICAgICB3aW5kb3cub3BlbihwcmltYXJ5RG93bmxvYWRVcmwsICdfYmxhbmsnKTtcbiAgICB9O1xuXG4gICAgY29uc3QgaGFuZGxlQmFjayA9ICgpID0+IHtcbiAgICAgICAgaWYgKHdpbmRvdy5oaXN0b3J5Lmxlbmd0aCA+IDEpIHtcbiAgICAgICAgICAgIHdpbmRvdy5oaXN0b3J5LmJhY2soKTtcbiAgICAgICAgfSBlbHNlIHtcbiAgICAgICAgICAgIHdpbmRvdy5sb2NhdGlvbi5ocmVmID0gYC9hZG1pbi9yZXNvdXJjZXMvRmlsZS9yZWNvcmRzLyR7ZmlsZUlkfS9zaG93YDtcbiAgICAgICAgfVxuICAgIH07XG5cbiAgICByZXR1cm4gKFxuICAgICAgICA8Qm94IHA9XCJ4eGxcIiBzdHlsZT17eyBtYXhXaWR0aDogJzg0MHB4JywgbWFyZ2luOiAnMCBhdXRvJywgZm9udEZhbWlseTogXCInUG9wcGlucycsIHNhbnMtc2VyaWZcIiB9fT5cbiAgICAgICAgICAgIDxCb3hcbiAgICAgICAgICAgICAgICBwPVwieGxcIlxuICAgICAgICAgICAgICAgIHN0eWxlPXt7XG4gICAgICAgICAgICAgICAgICAgIGJhY2tncm91bmRDb2xvcjogJyMxNjE5MjQnLFxuICAgICAgICAgICAgICAgICAgICBib3JkZXI6ICcxcHggc29saWQgcmdiYSgyNTUsIDIxNSwgMCwgMC4zNSknLFxuICAgICAgICAgICAgICAgICAgICBib3JkZXJSYWRpdXM6ICcxNnB4JyxcbiAgICAgICAgICAgICAgICAgICAgYm94U2hhZG93OiAnMCAxMnB4IDM1cHggcmdiYSgwLCAwLCAwLCAwLjY1KSdcbiAgICAgICAgICAgICAgICB9fVxuICAgICAgICAgICAgPlxuICAgICAgICAgICAgICAgIHsvKiBIZWFkZXIgKi99XG4gICAgICAgICAgICAgICAgPEJveCBmbGV4IGp1c3RpZnlDb250ZW50PVwic3BhY2UtYmV0d2VlblwiIGFsaWduSXRlbXM9XCJjZW50ZXJcIiBtYj1cInhsXCI+XG4gICAgICAgICAgICAgICAgICAgIDxCb3g+XG4gICAgICAgICAgICAgICAgICAgICAgICA8VGV4dCB2YXJpYW50PVwiaDNcIiBzdHlsZT17eyBjb2xvcjogJyNGRkQ3MDAnLCBtYXJnaW46IDAsIGZvbnRXZWlnaHQ6IDcwMCB9fT5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8SWNvbiBpY29uPVwiRG93bmxvYWRcIiBzdHlsZT17eyBtYXJnaW5SaWdodDogJzEwcHgnIH19IC8+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgRG93bmxvYWQgSW5zcGVjdG9yICYgVVJMIFZhbGlkYXRvclxuICAgICAgICAgICAgICAgICAgICAgICAgPC9UZXh0PlxuICAgICAgICAgICAgICAgICAgICAgICAgPFRleHQgc3R5bGU9e3sgY29sb3I6ICcjYWFhJywgZm9udFNpemU6ICcxM3B4JywgbWFyZ2luVG9wOiAnNHB4JyB9fT5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICBJbnNwZWN0LCB2ZXJpZnksIGNvcHkgb3IgdGVzdCBkb3dubG9hZCBVUkxzIHNhZmVseSB3aXRob3V0IHVud2FudGVkIGRvd25sb2Fkc1xuICAgICAgICAgICAgICAgICAgICAgICAgPC9UZXh0PlxuICAgICAgICAgICAgICAgICAgICA8L0JveD5cbiAgICAgICAgICAgICAgICAgICAgPEJ1dHRvbiB2YXJpYW50PVwibGlnaHRcIiBzaXplPVwic21cIiBvbkNsaWNrPXtoYW5kbGVCYWNrfSBzdHlsZT17eyBjdXJzb3I6ICdwb2ludGVyJyB9fT5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxJY29uIGljb249XCJBcnJvd0xlZnRcIiBzdHlsZT17eyBtYXJnaW5SaWdodDogJzZweCcgfX0gLz5cbiAgICAgICAgICAgICAgICAgICAgICAgIEJhY2sgdG8gTW9kXG4gICAgICAgICAgICAgICAgICAgIDwvQnV0dG9uPlxuICAgICAgICAgICAgICAgIDwvQm94PlxuXG4gICAgICAgICAgICAgICAgey8qIE1vZCBNZXRhIFNuYXBzaG90ICovfVxuICAgICAgICAgICAgICAgIDxCb3hcbiAgICAgICAgICAgICAgICAgICAgcD1cImxnXCJcbiAgICAgICAgICAgICAgICAgICAgbWI9XCJ4bFwiXG4gICAgICAgICAgICAgICAgICAgIHN0eWxlPXt7XG4gICAgICAgICAgICAgICAgICAgICAgICBiYWNrZ3JvdW5kQ29sb3I6ICcjMGUxMDE3JyxcbiAgICAgICAgICAgICAgICAgICAgICAgIGJvcmRlclJhZGl1czogJzEwcHgnLFxuICAgICAgICAgICAgICAgICAgICAgICAgYm9yZGVyOiAnMXB4IHNvbGlkIHJnYmEoMjU1LCAyNTUsIDI1NSwgMC4wOCknXG4gICAgICAgICAgICAgICAgICAgIH19XG4gICAgICAgICAgICAgICAgPlxuICAgICAgICAgICAgICAgICAgICA8Qm94IGZsZXgganVzdGlmeUNvbnRlbnQ9XCJzcGFjZS1iZXR3ZWVuXCIgYWxpZ25JdGVtcz1cImNlbnRlclwiIGZsZXhXcmFwPVwid3JhcFwiIHN0eWxlPXt7IGdhcDogJzEwcHgnIH19PlxuICAgICAgICAgICAgICAgICAgICAgICAgPGRpdj5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8VGV4dCBzdHlsZT17eyBjb2xvcjogJyNmZmYnLCBmb250U2l6ZTogJzE2cHgnLCBmb250V2VpZ2h0OiA2MDAgfX0+e2ZpbGVOYW1lfTwvVGV4dD5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8VGV4dCBzdHlsZT17eyBjb2xvcjogJyM4ODgnLCBmb250U2l6ZTogJzEycHgnIH19PklEOiB7ZmlsZUlkfTwvVGV4dD5cbiAgICAgICAgICAgICAgICAgICAgICAgIDwvZGl2PlxuICAgICAgICAgICAgICAgICAgICAgICAgPEJveCBmbGV4IHN0eWxlPXt7IGdhcDogJzhweCcgfX0+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgPEJhZGdlIHZhcmlhbnQ9XCJwcmltYXJ5XCIgc3R5bGU9e3sgYmFja2dyb3VuZENvbG9yOiAnIzJhMmY0NScsIGNvbG9yOiAnI2MwYzZlMCcgfX0+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHZ7ZmlsZVZlcnNpb259XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgPC9CYWRnZT5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8QmFkZ2UgdmFyaWFudD1cImluZm9cIiBzdHlsZT17eyBiYWNrZ3JvdW5kQ29sb3I6ICcjMWQzNTU3JywgY29sb3I6ICcjNjRiNWY2JyB9fT5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgU2l6ZToge2ZpbGVTaXplfVxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIDwvQmFkZ2U+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAge2lzTXVsdGlQYXJ0ICYmIChcbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPEJhZGdlIHZhcmlhbnQ9XCJ3YXJuaW5nXCIgc3R5bGU9e3sgYmFja2dyb3VuZENvbG9yOiAnIzRhMzgwMCcsIGNvbG9yOiAnI2ZmZDU0ZicgfX0+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBNdWx0aS1QYXJ0IEZpbGVcbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPC9CYWRnZT5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICApfVxuICAgICAgICAgICAgICAgICAgICAgICAgPC9Cb3g+XG4gICAgICAgICAgICAgICAgICAgIDwvQm94PlxuICAgICAgICAgICAgICAgIDwvQm94PlxuXG4gICAgICAgICAgICAgICAgey8qIFByaW1hcnkgVmFsaWQgVVJMIEJveCAqL31cbiAgICAgICAgICAgICAgICA8Qm94IG1iPVwieGxcIj5cbiAgICAgICAgICAgICAgICAgICAgPFRleHQgc3R5bGU9e3sgY29sb3I6ICcjRkZENzAwJywgZm9udFdlaWdodDogNjAwLCBmb250U2l6ZTogJzEzcHgnLCB0ZXh0VHJhbnNmb3JtOiAndXBwZXJjYXNlJywgbGV0dGVyU3BhY2luZzogJzAuNXB4JywgbWFyZ2luQm90dG9tOiAnOHB4JyB9fT5cbiAgICAgICAgICAgICAgICAgICAgICAgIFByaW1hcnkgVmVyaWZpZWQgRG93bmxvYWQgUm91dGU6XG4gICAgICAgICAgICAgICAgICAgIDwvVGV4dD5cbiAgICAgICAgICAgICAgICAgICAgPEJveFxuICAgICAgICAgICAgICAgICAgICAgICAgcD1cIm1kXCJcbiAgICAgICAgICAgICAgICAgICAgICAgIHN0eWxlPXt7XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgYmFja2dyb3VuZENvbG9yOiAnIzBiMGMxMCcsXG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgYm9yZGVyOiAnMXB4IHNvbGlkICMzMzMnLFxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIGJvcmRlclJhZGl1czogJzhweCcsXG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgZGlzcGxheTogJ2ZsZXgnLFxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIGFsaWduSXRlbXM6ICdjZW50ZXInLFxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIGp1c3RpZnlDb250ZW50OiAnc3BhY2UtYmV0d2VlbicsXG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgZ2FwOiAnMTJweCdcbiAgICAgICAgICAgICAgICAgICAgICAgIH19XG4gICAgICAgICAgICAgICAgICAgID5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxUZXh0IHN0eWxlPXt7IGNvbG9yOiAnIzAwZTVmZicsIGZvbnRGYW1pbHk6ICdtb25vc3BhY2UnLCBmb250U2l6ZTogJzEzcHgnLCB3b3JkQnJlYWs6ICdicmVhay1hbGwnIH19PlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIHtwcmltYXJ5RG93bmxvYWRVcmx9XG4gICAgICAgICAgICAgICAgICAgICAgICA8L1RleHQ+XG4gICAgICAgICAgICAgICAgICAgICAgICA8Qm94IGZsZXggc3R5bGU9e3sgZ2FwOiAnOHB4JywgZmxleFNocmluazogMCB9fT5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8QnV0dG9uXG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHNpemU9XCJzbVwiXG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHZhcmlhbnQ9XCJzZWNvbmRhcnlcIlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBvbkNsaWNrPXsoKSA9PiBoYW5kbGVDb3B5KHByaW1hcnlEb3dubG9hZFVybCl9XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHN0eWxlPXt7IGN1cnNvcjogJ3BvaW50ZXInLCBiYWNrZ3JvdW5kOiBjb3BpZWQgPyAnIzJlY2M3MScgOiB1bmRlZmluZWQgfX1cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxJY29uIGljb249e2NvcGllZCA/ICdDaGVjaycgOiAnQ29weSd9IHN0eWxlPXt7IG1hcmdpblJpZ2h0OiAnNnB4JyB9fSAvPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICB7Y29waWVkID8gJ0NvcGllZCcgOiAnQ29weSBVUkwnfVxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIDwvQnV0dG9uPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxCdXR0b25cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgc2l6ZT1cInNtXCJcbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgdmFyaWFudD1cInByaW1hcnlcIlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBvbkNsaWNrPXtoYW5kbGVWZXJpZnlFbmRwb2ludH1cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgZGlzYWJsZWQ9e3ZlcmlmeWluZ31cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgc3R5bGU9e3sgYmFja2dyb3VuZENvbG9yOiAnIzAwYzg1MycsIGNvbG9yOiAnI2ZmZicsIGZvbnRXZWlnaHQ6IDYwMCwgY3Vyc29yOiAncG9pbnRlcicgfX1cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxJY29uIGljb249e3ZlcmlmeWluZyA/ICdMb2FkZXInIDogJ0NoZWNrQ2lyY2xlJ30gc3R5bGU9e3sgbWFyZ2luUmlnaHQ6ICc2cHgnIH19IC8+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHt2ZXJpZnlpbmcgPyAnVGVzdGluZy4uLicgOiAnVGVzdCBWYWxpZGl0eSAoU2FmZSknfVxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIDwvQnV0dG9uPlxuICAgICAgICAgICAgICAgICAgICAgICAgPC9Cb3g+XG4gICAgICAgICAgICAgICAgICAgIDwvQm94PlxuXG4gICAgICAgICAgICAgICAgICAgIHsvKiBWZXJpZmljYXRpb24gUmVzdWx0IEZlZWRiYWNrIENhcmQgKi99XG4gICAgICAgICAgICAgICAgICAgIHt2ZXJpZmljYXRpb25SZXN1bHQgJiYgKFxuICAgICAgICAgICAgICAgICAgICAgICAgPEJveFxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIG10PVwibWRcIlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIHA9XCJtZFwiXG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgc3R5bGU9e3tcbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgYmFja2dyb3VuZENvbG9yOiB2ZXJpZmljYXRpb25SZXN1bHQuaXNPayA/ICdyZ2JhKDAsIDIwMCwgODMsIDAuMTIpJyA6ICdyZ2JhKDIzMSwgNzYsIDYwLCAwLjE1KScsXG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIGJvcmRlcjogYDFweCBzb2xpZCAke3ZlcmlmaWNhdGlvblJlc3VsdC5pc09rID8gJ3JnYmEoMCwgMjAwLCA4MywgMC40KScgOiAncmdiYSgyMzEsIDc2LCA2MCwgMC40KSd9YCxcbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgYm9yZGVyUmFkaXVzOiAnOHB4J1xuICAgICAgICAgICAgICAgICAgICAgICAgICAgIH19XG4gICAgICAgICAgICAgICAgICAgICAgICA+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgPEJveCBmbGV4IGp1c3RpZnlDb250ZW50PVwic3BhY2UtYmV0d2VlblwiIGFsaWduSXRlbXM9XCJjZW50ZXJcIj5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPFRleHQgc3R5bGU9e3sgY29sb3I6IHZlcmlmaWNhdGlvblJlc3VsdC5pc09rID8gJyMyZWNjNzEnIDogJyNlNzRjM2MnLCBmb250V2VpZ2h0OiA2MDAsIGZvbnRTaXplOiAnMTNweCcgfX0+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICB7dmVyaWZpY2F0aW9uUmVzdWx0LmlzT2sgPyAn4pyTIFJvdXRlIFZlcmlmaWVkIEFjdGl2ZSAmIEhlYWx0aHknIDogJ+KaoO+4jyBWZXJpZmljYXRpb24gSXNzdWUgRGV0ZWN0ZWQnfVxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L1RleHQ+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxUZXh0IHN0eWxlPXt7IGNvbG9yOiAnIzg4OCcsIGZvbnRTaXplOiAnMTFweCcgfX0+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBUZXN0ZWQgYXQge3ZlcmlmaWNhdGlvblJlc3VsdC50aW1lc3RhbXB9XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDwvVGV4dD5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L0JveD5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8VGV4dCBzdHlsZT17eyBjb2xvcjogJyNjY2MnLCBmb250U2l6ZTogJzEycHgnLCBtYXJnaW5Ub3A6ICc0cHgnIH19PlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBIVFRQIFN0YXR1czogPHN0cm9uZz57dmVyaWZpY2F0aW9uUmVzdWx0LnN0YXR1c30ge3ZlcmlmaWNhdGlvblJlc3VsdC5zdGF0dXNUZXh0fTwvc3Ryb25nPiAmYnVsbDsgQ29udGVudC1UeXBlOiA8c3Ryb25nPnt2ZXJpZmljYXRpb25SZXN1bHQuY29udGVudFR5cGV9PC9zdHJvbmc+ICZidWxsOyBTYWZlIFRlc3QgKG5vIGxvY2FsIGRvd25sb2FkIHRyaWdnZXJlZClcbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L1RleHQ+XG4gICAgICAgICAgICAgICAgICAgICAgICA8L0JveD5cbiAgICAgICAgICAgICAgICAgICAgKX1cbiAgICAgICAgICAgICAgICA8L0JveD5cblxuICAgICAgICAgICAgICAgIHsvKiBBZGRpdGlvbmFsIEVuZHBvaW50cyAmIENsb3VkIFN0b3JhZ2UgSW5mbyAqL31cbiAgICAgICAgICAgICAgICA8Qm94IG1iPVwibGdcIj5cbiAgICAgICAgICAgICAgICAgICAge2V4dGVybmFsVXJsICYmIChcbiAgICAgICAgICAgICAgICAgICAgICAgIDxCb3ggbWI9XCJtZFwiPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxUZXh0IHN0eWxlPXt7IGNvbG9yOiAnI2JiYicsIGZvbnRTaXplOiAnMTJweCcsIGZvbnRXZWlnaHQ6IDYwMCwgbWFyZ2luQm90dG9tOiAnNHB4JyB9fT5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgRXh0ZXJuYWwgQ2xvdWQgTWlycm9yIFVSTDpcbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L1RleHQ+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgPEJveCBwPVwic21cIiBzdHlsZT17eyBiYWNrZ3JvdW5kQ29sb3I6ICcjMGIwYzEwJywgYm9yZGVyOiAnMXB4IHNvbGlkICMyMjInLCBib3JkZXJSYWRpdXM6ICc2cHgnLCBkaXNwbGF5OiAnZmxleCcsIGp1c3RpZnlDb250ZW50OiAnc3BhY2UtYmV0d2VlbicsIGFsaWduSXRlbXM6ICdjZW50ZXInIH19PlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8VGV4dCBzdHlsZT17eyBjb2xvcjogJyNjY2MnLCBmb250U2l6ZTogJzEycHgnLCBmb250RmFtaWx5OiAnbW9ub3NwYWNlJywgd29yZEJyZWFrOiAnYnJlYWstYWxsJyB9fT57ZXh0ZXJuYWxVcmx9PC9UZXh0PlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8QnV0dG9uIHNpemU9XCJzbVwiIHZhcmlhbnQ9XCJ0ZXh0XCIgb25DbGljaz17KCkgPT4gaGFuZGxlQ29weShleHRlcm5hbFVybCl9IHN0eWxlPXt7IGN1cnNvcjogJ3BvaW50ZXInLCBjb2xvcjogJyNGRkQ3MDAnIH19PlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPEljb24gaWNvbj1cIkNvcHlcIiAvPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L0J1dHRvbj5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L0JveD5cbiAgICAgICAgICAgICAgICAgICAgICAgIDwvQm94PlxuICAgICAgICAgICAgICAgICAgICApfVxuXG4gICAgICAgICAgICAgICAgICAgIHtmaWxlS2V5ICYmIChcbiAgICAgICAgICAgICAgICAgICAgICAgIDxCb3ggbWI9XCJtZFwiPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxUZXh0IHN0eWxlPXt7IGNvbG9yOiAnI2JiYicsIGZvbnRTaXplOiAnMTJweCcsIGZvbnRXZWlnaHQ6IDYwMCwgbWFyZ2luQm90dG9tOiAnNHB4JyB9fT5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgQmFja2JsYXplIEIyIFN0b3JhZ2UgS2V5OlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIDwvVGV4dD5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8Qm94IHA9XCJzbVwiIHN0eWxlPXt7IGJhY2tncm91bmRDb2xvcjogJyMwYjBjMTAnLCBib3JkZXI6ICcxcHggc29saWQgIzIyMicsIGJvcmRlclJhZGl1czogJzZweCcsIGRpc3BsYXk6ICdmbGV4JywganVzdGlmeUNvbnRlbnQ6ICdzcGFjZS1iZXR3ZWVuJywgYWxpZ25JdGVtczogJ2NlbnRlcicgfX0+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxUZXh0IHN0eWxlPXt7IGNvbG9yOiAnI2FhYScsIGZvbnRTaXplOiAnMTJweCcsIGZvbnRGYW1pbHk6ICdtb25vc3BhY2UnLCB3b3JkQnJlYWs6ICdicmVhay1hbGwnIH19PntmaWxlS2V5fTwvVGV4dD5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPEJ1dHRvbiBzaXplPVwic21cIiB2YXJpYW50PVwidGV4dFwiIG9uQ2xpY2s9eygpID0+IGhhbmRsZUNvcHkoZmlsZUtleSl9IHN0eWxlPXt7IGN1cnNvcjogJ3BvaW50ZXInLCBjb2xvcjogJyNGRkQ3MDAnIH19PlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPEljb24gaWNvbj1cIkNvcHlcIiAvPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L0J1dHRvbj5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L0JveD5cbiAgICAgICAgICAgICAgICAgICAgICAgIDwvQm94PlxuICAgICAgICAgICAgICAgICAgICApfVxuXG4gICAgICAgICAgICAgICAgICAgIHtkaXJlY3RVcmwgJiYgKFxuICAgICAgICAgICAgICAgICAgICAgICAgPEJveCBtYj1cIm1kXCI+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgPFRleHQgc3R5bGU9e3sgY29sb3I6ICcjYmJiJywgZm9udFNpemU6ICcxMnB4JywgZm9udFdlaWdodDogNjAwLCBtYXJnaW5Cb3R0b206ICc0cHgnIH19PlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBEaXJlY3QgQ0ROIC8gQ2xvdWRmbGFyZSBQYXNzdGhyb3VnaDpcbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L1RleHQ+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgPEJveCBwPVwic21cIiBzdHlsZT17eyBiYWNrZ3JvdW5kQ29sb3I6ICcjMGIwYzEwJywgYm9yZGVyOiAnMXB4IHNvbGlkICMyMjInLCBib3JkZXJSYWRpdXM6ICc2cHgnLCBkaXNwbGF5OiAnZmxleCcsIGp1c3RpZnlDb250ZW50OiAnc3BhY2UtYmV0d2VlbicsIGFsaWduSXRlbXM6ICdjZW50ZXInIH19PlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8VGV4dCBzdHlsZT17eyBjb2xvcjogJyMyZWNjNzEnLCBmb250U2l6ZTogJzEycHgnLCBmb250RmFtaWx5OiAnbW9ub3NwYWNlJywgd29yZEJyZWFrOiAnYnJlYWstYWxsJyB9fT57ZGlyZWN0VXJsfTwvVGV4dD5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPEJ1dHRvbiBzaXplPVwic21cIiB2YXJpYW50PVwidGV4dFwiIG9uQ2xpY2s9eygpID0+IGhhbmRsZUNvcHkoZGlyZWN0VXJsKX0gc3R5bGU9e3sgY3Vyc29yOiAncG9pbnRlcicsIGNvbG9yOiAnI0ZGRDcwMCcgfX0+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICA8SWNvbiBpY29uPVwiQ29weVwiIC8+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIDwvQnV0dG9uPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIDwvQm94PlxuICAgICAgICAgICAgICAgICAgICAgICAgPC9Cb3g+XG4gICAgICAgICAgICAgICAgICAgICl9XG4gICAgICAgICAgICAgICAgPC9Cb3g+XG5cbiAgICAgICAgICAgICAgICB7LyogRXhwbGljaXQgRG93bmxvYWQgQ29uZmlybWF0aW9uIE1vZGFsIC8gQ2FyZCAqL31cbiAgICAgICAgICAgICAgICB7c2hvd0Rvd25sb2FkQ29uZmlybSAmJiAoXG4gICAgICAgICAgICAgICAgICAgIDxCb3hcbiAgICAgICAgICAgICAgICAgICAgICAgIHA9XCJsZ1wiXG4gICAgICAgICAgICAgICAgICAgICAgICBtYj1cImxnXCJcbiAgICAgICAgICAgICAgICAgICAgICAgIHN0eWxlPXt7XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgYmFja2dyb3VuZENvbG9yOiAncmdiYSgyNTUsIDE5MywgNywgMC4xKScsXG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgYm9yZGVyOiAnMS41cHggc29saWQgI2ZmYzEwNycsXG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgYm9yZGVyUmFkaXVzOiAnMTBweCdcbiAgICAgICAgICAgICAgICAgICAgICAgIH19XG4gICAgICAgICAgICAgICAgICAgID5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxUZXh0IHN0eWxlPXt7IGNvbG9yOiAnI2ZmZDU0ZicsIGZvbnRXZWlnaHQ6IDcwMCwgZm9udFNpemU6ICcxNHB4JywgbWFyZ2luQm90dG9tOiAnNnB4JyB9fT5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8SWNvbiBpY29uPVwiQWxlcnRUcmlhbmdsZVwiIHN0eWxlPXt7IG1hcmdpblJpZ2h0OiAnNnB4JyB9fSAvPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIENvbmZpcm0gUmVhbCBEb3dubG9hZFxuICAgICAgICAgICAgICAgICAgICAgICAgPC9UZXh0PlxuICAgICAgICAgICAgICAgICAgICAgICAgPFRleHQgc3R5bGU9e3sgY29sb3I6ICcjZWVlJywgZm9udFNpemU6ICcxM3B4JywgbWFyZ2luQm90dG9tOiAnMTJweCcgfX0+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgWW91IGFyZSBhYm91dCB0byBzdGFydCBkb3dubG9hZGluZyB0aGUgYWN0dWFsIG1vZCBmaWxlICh7ZmlsZU5hbWV9LCB7ZmlsZVNpemV9KSBkaXJlY3RseSBvbnRvIHlvdXIgY29tcHV0ZXIuIEFyZSB5b3Ugc3VyZT9cbiAgICAgICAgICAgICAgICAgICAgICAgIDwvVGV4dD5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxCb3ggZmxleCBzdHlsZT17eyBnYXA6ICcxMHB4JyB9fT5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8QnV0dG9uXG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHNpemU9XCJzbVwiXG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHZhcmlhbnQ9XCJwcmltYXJ5XCJcbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgb25DbGljaz17aGFuZGxlQ29uZmlybURvd25sb2FkfVxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBzdHlsZT17eyBiYWNrZ3JvdW5kQ29sb3I6ICcjRkZENzAwJywgY29sb3I6ICcjMDAwJywgZm9udFdlaWdodDogNjAwLCBjdXJzb3I6ICdwb2ludGVyJyB9fVxuICAgICAgICAgICAgICAgICAgICAgICAgICAgID5cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgPEljb24gaWNvbj1cIkRvd25sb2FkXCIgc3R5bGU9e3sgbWFyZ2luUmlnaHQ6ICc2cHgnIH19IC8+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIFllcywgRG93bmxvYWQgRmlsZSB0byBQQ1xuICAgICAgICAgICAgICAgICAgICAgICAgICAgIDwvQnV0dG9uPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxCdXR0b25cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgc2l6ZT1cInNtXCJcbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgdmFyaWFudD1cImxpZ2h0XCJcbiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgb25DbGljaz17KCkgPT4gc2V0U2hvd0Rvd25sb2FkQ29uZmlybShmYWxzZSl9XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHN0eWxlPXt7IGN1cnNvcjogJ3BvaW50ZXInIH19XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBDYW5jZWxcbiAgICAgICAgICAgICAgICAgICAgICAgICAgICA8L0J1dHRvbj5cbiAgICAgICAgICAgICAgICAgICAgICAgIDwvQm94PlxuICAgICAgICAgICAgICAgICAgICA8L0JveD5cbiAgICAgICAgICAgICAgICApfVxuXG4gICAgICAgICAgICAgICAgey8qIEZvb3RlciBCdXR0b25zICovfVxuICAgICAgICAgICAgICAgIDxCb3ggZmxleCBqdXN0aWZ5Q29udGVudD1cInNwYWNlLWJldHdlZW5cIiBhbGlnbkl0ZW1zPVwiY2VudGVyXCIgbXQ9XCJ4bFwiIHB0PVwibGdcIiBib3JkZXJUb3A9XCIxcHggc29saWQgcmdiYSgyNTUsIDI1NSwgMjU1LCAwLjA4KVwiPlxuICAgICAgICAgICAgICAgICAgICA8QnV0dG9uXG4gICAgICAgICAgICAgICAgICAgICAgICB2YXJpYW50PVwidGV4dFwiXG4gICAgICAgICAgICAgICAgICAgICAgICBvbkNsaWNrPXsoKSA9PiB3aW5kb3cub3BlbihgL21vZHMvJHtmaWxlSWR9YCwgJ19ibGFuaycpfVxuICAgICAgICAgICAgICAgICAgICAgICAgc3R5bGU9e3sgY29sb3I6ICcjNjRiNWY2JywgY3Vyc29yOiAncG9pbnRlcicgfX1cbiAgICAgICAgICAgICAgICAgICAgPlxuICAgICAgICAgICAgICAgICAgICAgICAgPEljb24gaWNvbj1cIkV4dGVybmFsTGlua1wiIHN0eWxlPXt7IG1hcmdpblJpZ2h0OiAnNnB4JyB9fSAvPlxuICAgICAgICAgICAgICAgICAgICAgICAgVmlldyBQdWJsaWMgTW9kIFBhZ2VcbiAgICAgICAgICAgICAgICAgICAgPC9CdXR0b24+XG4gICAgICAgICAgICAgICAgICAgIDxCb3ggZmxleCBzdHlsZT17eyBnYXA6ICcxMHB4JyB9fT5cbiAgICAgICAgICAgICAgICAgICAgICAgIDxCdXR0b24gdmFyaWFudD1cImxpZ2h0XCIgb25DbGljaz17aGFuZGxlQmFja30gc3R5bGU9e3sgY3Vyc29yOiAncG9pbnRlcicgfX0+XG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgRG9uZVxuICAgICAgICAgICAgICAgICAgICAgICAgPC9CdXR0b24+XG4gICAgICAgICAgICAgICAgICAgICAgICA8QnV0dG9uXG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgdmFyaWFudD1cInNlY29uZGFyeVwiXG4gICAgICAgICAgICAgICAgICAgICAgICAgICAgb25DbGljaz17KCkgPT4gc2V0U2hvd0Rvd25sb2FkQ29uZmlybSh0cnVlKX1cbiAgICAgICAgICAgICAgICAgICAgICAgICAgICBzdHlsZT17eyBjdXJzb3I6ICdwb2ludGVyJywgYm9yZGVyQ29sb3I6ICcjRkZENzAwJywgY29sb3I6ICcjRkZENzAwJyB9fVxuICAgICAgICAgICAgICAgICAgICAgICAgPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIDxJY29uIGljb249XCJEb3dubG9hZFwiIHN0eWxlPXt7IG1hcmdpblJpZ2h0OiAnNnB4JyB9fSAvPlxuICAgICAgICAgICAgICAgICAgICAgICAgICAgIERvd25sb2FkIHRvIExvY2FsIERldmljZS4uLlxuICAgICAgICAgICAgICAgICAgICAgICAgPC9CdXR0b24+XG4gICAgICAgICAgICAgICAgICAgIDwvQm94PlxuICAgICAgICAgICAgICAgIDwvQm94PlxuICAgICAgICAgICAgPC9Cb3g+XG4gICAgICAgIDwvQm94PlxuICAgICk7XG59O1xuXG5leHBvcnQgZGVmYXVsdCBEb3dubG9hZEluc3BlY3RvcjtcblxuIiwiaW1wb3J0IFJlYWN0IGZyb20gJ3JlYWN0JztcblxuY29uc3QgVmFyaWFudEJhZGdlID0gKHByb3BzKSA9PiB7XG4gIGNvbnN0IHsgcmVjb3JkLCBwcm9wZXJ0eSB9ID0gcHJvcHM7XG4gIGlmICghcmVjb3JkIHx8ICFyZWNvcmQucGFyYW1zIHx8ICFwcm9wZXJ0eSkgcmV0dXJuIG51bGw7XG4gIGNvbnN0IGlzVmFyaWFudCA9IHJlY29yZC5wYXJhbXNbcHJvcGVydHkubmFtZV07XG4gIGNvbnN0IGlzVmFyID0gaXNWYXJpYW50ID09PSB0cnVlIHx8IGlzVmFyaWFudCA9PT0gJ3RydWUnO1xuICBjb25zdCBtYXN0ZXJJZCA9IHJlY29yZC5wYXJhbXMubWFzdGVyRmlsZTtcbiAgY29uc3QgcmVjb3JkSWQgPSByZWNvcmQucGFyYW1zLl9pZCB8fCByZWNvcmQuaWQ7XG5cbiAgY29uc3QgaGFuZGxlQ2xpY2sgPSAoZSkgPT4ge1xuICAgIGUucHJldmVudERlZmF1bHQoKTtcbiAgICBlLnN0b3BQcm9wYWdhdGlvbigpO1xuICAgIGlmIChpc1ZhciAmJiBtYXN0ZXJJZCkge1xuICAgICAgd2luZG93LmxvY2F0aW9uLmhyZWYgPSBgL2FkbWluL3Jlc291cmNlcy9GaWxlL3JlY29yZHMvJHttYXN0ZXJJZH0vc2hvd2A7XG4gICAgfSBlbHNlIHtcbiAgICAgIHdpbmRvdy5sb2NhdGlvbi5ocmVmID0gYC9hZG1pbi9yZXNvdXJjZXMvRmlsZT9maWx0ZXJzLm1hc3RlckZpbGU9JHtyZWNvcmRJZH1gO1xuICAgIH1cbiAgfTtcblxuICBpZiAoaXNWYXIpIHtcbiAgICByZXR1cm4gKFxuICAgICAgPGFcbiAgICAgICAgaHJlZj17bWFzdGVySWQgPyBgL2FkbWluL3Jlc291cmNlcy9GaWxlL3JlY29yZHMvJHttYXN0ZXJJZH0vc2hvd2AgOiAnIyd9XG4gICAgICAgIG9uQ2xpY2s9e2hhbmRsZUNsaWNrfVxuICAgICAgICB0aXRsZT17bWFzdGVySWQgPyBgQ2xpY2sgdG8gdmlldyBNYXN0ZXIgQXBwICgke21hc3RlcklkfSlgIDogJ1ZhcmlhbnQgTW9kJ31cbiAgICAgICAgY2xhc3NOYW1lPVwiYWRtaW4tY3VzdG9tLWNoaXBcIlxuICAgICAgICBkYXRhLWJhZGdlLXZhbD1cInZhcmlhbnQtY2hpbGRcIlxuICAgICAgICBzdHlsZT17e1xuICAgICAgICAgIGRpc3BsYXk6ICdpbmxpbmUtZmxleCcsXG4gICAgICAgICAgYWxpZ25JdGVtczogJ2NlbnRlcicsXG4gICAgICAgICAgZ2FwOiAnNnB4JyxcbiAgICAgICAgICBwYWRkaW5nOiAnNHB4IDExcHgnLFxuICAgICAgICAgIGJvcmRlclJhZGl1czogJzIwcHgnLFxuICAgICAgICAgIGZvbnRTaXplOiAnMTFweCcsXG4gICAgICAgICAgZm9udFdlaWdodDogNzAwLFxuICAgICAgICAgIGxldHRlclNwYWNpbmc6ICcwLjA2ZW0nLFxuICAgICAgICAgIHRleHRUcmFuc2Zvcm06ICd1cHBlcmNhc2UnLFxuICAgICAgICAgIGJhY2tncm91bmQ6ICdsaW5lYXItZ3JhZGllbnQoMTQ1ZGVnLCByZ2JhKDE4NiwgMTA0LCAyMDAsIDAuMjgpIDAlLCByZ2JhKDY1LCAyNSwgNzUsIDAuMzUpIDEwMCUpJyxcbiAgICAgICAgICBjb2xvcjogJyNlMWJlZTcnLFxuICAgICAgICAgIGJvcmRlcjogJzFweCBzb2xpZCByZ2JhKDE4NiwgMTA0LCAyMDAsIDAuNyknLFxuICAgICAgICAgIGJveFNoYWRvdzogJ2luc2V0IDAgMS41cHggMnB4IHJnYmEoMjU1LCAyNTUsIDI1NSwgMC4yKSwgMCAwIDEwcHggcmdiYSgxODYsIDEwNCwgMjAwLCAwLjMpJyxcbiAgICAgICAgICB0ZXh0U2hhZG93OiAnMCAwIDZweCByZ2JhKDIwNiwgMTQ3LCAyMTYsIDAuNCknLFxuICAgICAgICAgIGZvbnRGYW1pbHk6IFwiJ1BvcHBpbnMnLCBzYW5zLXNlcmlmXCIsXG4gICAgICAgICAgdGV4dERlY29yYXRpb246ICdub25lJyxcbiAgICAgICAgICBjdXJzb3I6ICdwb2ludGVyJyxcbiAgICAgICAgICB0cmFuc2l0aW9uOiAnYWxsIDAuMnMgZWFzZSdcbiAgICAgICAgfX1cbiAgICAgICAgb25Nb3VzZUVudGVyPXsoZSkgPT4geyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUudHJhbnNmb3JtID0gJ3NjYWxlKDEuMDUpJzsgZS5jdXJyZW50VGFyZ2V0LnN0eWxlLmJvcmRlckNvbG9yID0gJyNjZTkzZDgnOyB9fVxuICAgICAgICBvbk1vdXNlTGVhdmU9eyhlKSA9PiB7IGUuY3VycmVudFRhcmdldC5zdHlsZS50cmFuc2Zvcm0gPSAnc2NhbGUoMSknOyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUuYm9yZGVyQ29sb3IgPSAncmdiYSgxODYsIDEwNCwgMjAwLCAwLjcpJzsgfX1cbiAgICAgID5cbiAgICAgICAgPHNwYW4gc3R5bGU9e3sgZm9udFNpemU6ICcxMHB4JyB9fT7imqE8L3NwYW4+IFZhcmlhbnRcbiAgICAgIDwvYT5cbiAgICApO1xuICB9XG5cbiAgcmV0dXJuIChcbiAgICA8YVxuICAgICAgaHJlZj17YC9hZG1pbi9yZXNvdXJjZXMvRmlsZT9maWx0ZXJzLm1hc3RlckZpbGU9JHtyZWNvcmRJZH1gfVxuICAgICAgb25DbGljaz17aGFuZGxlQ2xpY2t9XG4gICAgICB0aXRsZT1cIkNsaWNrIHRvIHZpZXcgYWxsIFZhcmlhbnRzIG9mIHRoaXMgTWFzdGVyIE1vZFwiXG4gICAgICBjbGFzc05hbWU9XCJhZG1pbi1jdXN0b20tY2hpcFwiXG4gICAgICBkYXRhLWJhZGdlLXZhbD1cInZhcmlhbnQtbWFzdGVyXCJcbiAgICAgIHN0eWxlPXt7XG4gICAgICAgIGRpc3BsYXk6ICdpbmxpbmUtZmxleCcsXG4gICAgICAgIGFsaWduSXRlbXM6ICdjZW50ZXInLFxuICAgICAgICBnYXA6ICc2cHgnLFxuICAgICAgICBwYWRkaW5nOiAnNHB4IDExcHgnLFxuICAgICAgICBib3JkZXJSYWRpdXM6ICcyMHB4JyxcbiAgICAgICAgZm9udFNpemU6ICcxMXB4JyxcbiAgICAgICAgZm9udFdlaWdodDogNzAwLFxuICAgICAgICBsZXR0ZXJTcGFjaW5nOiAnMC4wNmVtJyxcbiAgICAgICAgdGV4dFRyYW5zZm9ybTogJ3VwcGVyY2FzZScsXG4gICAgICAgIGJhY2tncm91bmQ6ICdsaW5lYXItZ3JhZGllbnQoMTQ1ZGVnLCByZ2JhKDI1NSwgMjE1LCAwLCAwLjI1KSAwJSwgcmdiYSg5MCwgNzAsIDE1LCAwLjMpIDEwMCUpJyxcbiAgICAgICAgY29sb3I6ICcjRkZENzAwJyxcbiAgICAgICAgYm9yZGVyOiAnMXB4IHNvbGlkIHJnYmEoMjU1LCAyMTUsIDAsIDAuNzUpJyxcbiAgICAgICAgYm94U2hhZG93OiAnaW5zZXQgMCAxLjVweCAycHggcmdiYSgyNTUsIDI1NSwgMjU1LCAwLjIyKSwgMCAwIDEwcHggcmdiYSgyNTUsIDIxNSwgMCwgMC4zKScsXG4gICAgICAgIHRleHRTaGFkb3c6ICcwIDAgNnB4IHJnYmEoMjU1LCAyMTUsIDAsIDAuNCknLFxuICAgICAgICBmb250RmFtaWx5OiBcIidQb3BwaW5zJywgc2Fucy1zZXJpZlwiLFxuICAgICAgICB0ZXh0RGVjb3JhdGlvbjogJ25vbmUnLFxuICAgICAgICBjdXJzb3I6ICdwb2ludGVyJyxcbiAgICAgICAgdHJhbnNpdGlvbjogJ2FsbCAwLjJzIGVhc2UnXG4gICAgICB9fVxuICAgICAgb25Nb3VzZUVudGVyPXsoZSkgPT4geyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUudHJhbnNmb3JtID0gJ3NjYWxlKDEuMDUpJzsgZS5jdXJyZW50VGFyZ2V0LnN0eWxlLmJvcmRlckNvbG9yID0gJyNmZmYnOyB9fVxuICAgICAgb25Nb3VzZUxlYXZlPXsoZSkgPT4geyBlLmN1cnJlbnRUYXJnZXQuc3R5bGUudHJhbnNmb3JtID0gJ3NjYWxlKDEpJzsgZS5jdXJyZW50VGFyZ2V0LnN0eWxlLmJvcmRlckNvbG9yID0gJ3JnYmEoMjU1LCAyMTUsIDAsIDAuNzUpJzsgfX1cbiAgICA+XG4gICAgICA8c3BhbiBzdHlsZT17eyBmb250U2l6ZTogJzEwcHgnIH19PvCfkZE8L3NwYW4+IE1hc3RlclxuICAgIDwvYT5cbiAgKTtcbn07XG5cbmV4cG9ydCBkZWZhdWx0IFZhcmlhbnRCYWRnZTtcbiIsImltcG9ydCBSZWFjdCwgeyB1c2VTdGF0ZSwgdXNlRWZmZWN0IH0gZnJvbSAncmVhY3QnO1xuaW1wb3J0IHsgQm94IH0gZnJvbSAnQGFkbWluanMvZGVzaWduLXN5c3RlbSc7XG5cbmNvbnN0IEF2YXRhckNlbGwgPSAocHJvcHMpID0+IHtcbiAgICBjb25zdCB7IHJlY29yZCwgcHJvcGVydHksIHdoZXJlIH0gPSBwcm9wczsgXG4gICAgaWYgKCFyZWNvcmQgfHwgIXJlY29yZC5wYXJhbXMgfHwgIXByb3BlcnR5KSByZXR1cm4gbnVsbDtcbiAgICBjb25zdCBrZXkgPSByZWNvcmQucGFyYW1zW3Byb3BlcnR5Lm5hbWVdO1xuICAgIGNvbnN0IHVzZXJuYW1lID0gcmVjb3JkLnBhcmFtcy51c2VybmFtZSB8fCAnVXNlcic7XG5cbiAgICBjb25zdCBbaW1hZ2VVcmwsIHNldEltYWdlVXJsXSA9IHVzZVN0YXRlKG51bGwpO1xuICAgIGNvbnN0IFtsb2FkaW5nLCBzZXRMb2FkaW5nXSA9IHVzZVN0YXRlKHRydWUpO1xuICAgIGNvbnN0IFtoYXNFcnJvciwgc2V0SGFzRXJyb3JdID0gdXNlU3RhdGUoZmFsc2UpO1xuXG4gICAgdXNlRWZmZWN0KCgpID0+IHtcbiAgICAgICAgaWYgKCFrZXkpIHtcbiAgICAgICAgICAgIHNldExvYWRpbmcoZmFsc2UpO1xuICAgICAgICAgICAgcmV0dXJuO1xuICAgICAgICB9XG5cbiAgICAgICAgaWYgKGtleS5zdGFydHNXaXRoKCdodHRwOi8vJykgfHwga2V5LnN0YXJ0c1dpdGgoJ2h0dHBzOi8vJykpIHtcbiAgICAgICAgICAgIHNldEltYWdlVXJsKGtleSk7XG4gICAgICAgICAgICBzZXRMb2FkaW5nKGZhbHNlKTtcbiAgICAgICAgICAgIHJldHVybjtcbiAgICAgICAgfVxuXG4gICAgICAgIGNvbnN0IGZldGNoU2lnbmVkVXJsID0gYXN5bmMgKCkgPT4ge1xuICAgICAgICAgICAgdHJ5IHtcbiAgICAgICAgICAgICAgICBjb25zdCByZXNwb25zZSA9IGF3YWl0IGZldGNoKGAvYXBpL2FkbWluL3NpZ25lZC11cmw/a2V5PSR7ZW5jb2RlVVJJQ29tcG9uZW50KGtleSl9YCk7XG4gICAgICAgICAgICAgICAgaWYgKHJlc3BvbnNlLm9rKSB7XG4gICAgICAgICAgICAgICAgICAgIGNvbnN0IGRhdGEgPSBhd2FpdCByZXNwb25zZS5qc29uKCk7XG4gICAgICAgICAgICAgICAgICAgIHNldEltYWdlVXJsKGRhdGEudXJsKTtcbiAgICAgICAgICAgICAgICB9IGVsc2Uge1xuICAgICAgICAgICAgICAgICAgICBzZXRIYXNFcnJvcih0cnVlKTtcbiAgICAgICAgICAgICAgICB9XG4gICAgICAgICAgICB9IGNhdGNoIChlcnJvcikge1xuICAgICAgICAgICAgICAgIGNvbnNvbGUuZXJyb3IoXCJFcnJvciBmZXRjaGluZyBhdmF0YXIgVVJMOlwiLCBlcnJvcik7XG4gICAgICAgICAgICAgICAgc2V0SGFzRXJyb3IodHJ1ZSk7XG4gICAgICAgICAgICB9IGZpbmFsbHkge1xuICAgICAgICAgICAgICAgIHNldExvYWRpbmcoZmFsc2UpO1xuICAgICAgICAgICAgfVxuICAgICAgICB9O1xuXG4gICAgICAgIGZldGNoU2lnbmVkVXJsKCk7XG4gICAgfSwgW2tleV0pO1xuXG4gICAgY29uc3Qgc2l6ZSA9IHdoZXJlID09PSAnbGlzdCcgPyAnMzJweCcgOiAnMTIwcHgnO1xuXG4gICAgaWYgKGxvYWRpbmcpIHtcbiAgICAgICAgcmV0dXJuIDxCb3ggc3R5bGU9e3sgd2lkdGg6IHNpemUsIGhlaWdodDogc2l6ZSwgYm9yZGVyUmFkaXVzOiAnNTAlJywgYmFja2dyb3VuZENvbG9yOiAnIzMzMycgfX0gLz47XG4gICAgfVxuXG4gICAgY29uc3QgZGVmYXVsdEF2YXRhciA9ICcvaW1hZ2VzL2RlZmF1bHQtYXZhdGFyLnBuZyc7XG5cbiAgICByZXR1cm4gKFxuICAgICAgICA8Qm94PlxuICAgICAgICAgICAgPGltZyBcbiAgICAgICAgICAgICAgICBzcmM9eyghaW1hZ2VVcmwgfHwgaGFzRXJyb3IpID8gZGVmYXVsdEF2YXRhciA6IGltYWdlVXJsfSBcbiAgICAgICAgICAgICAgICBhbHQ9e3VzZXJuYW1lfVxuICAgICAgICAgICAgICAgIHN0eWxlPXt7IFxuICAgICAgICAgICAgICAgICAgICB3aWR0aDogc2l6ZSwgXG4gICAgICAgICAgICAgICAgICAgIGhlaWdodDogc2l6ZSwgXG4gICAgICAgICAgICAgICAgICAgIGJvcmRlclJhZGl1czogJzUwJScsIFxuICAgICAgICAgICAgICAgICAgICBvYmplY3RGaXQ6ICdjb3ZlcicsXG4gICAgICAgICAgICAgICAgICAgIGJvcmRlcjogJzJweCBzb2xpZCAjRkZENzAwJyxcbiAgICAgICAgICAgICAgICAgICAgYmFja2dyb3VuZENvbG9yOiAnIzFhMWExYSdcbiAgICAgICAgICAgICAgICB9fSBcbiAgICAgICAgICAgICAgICBvbkVycm9yPXsoZSkgPT4ge1xuICAgICAgICAgICAgICAgICAgICBpZiAoZS5jdXJyZW50VGFyZ2V0LnNyYyAhPT0gZGVmYXVsdEF2YXRhcikge1xuICAgICAgICAgICAgICAgICAgICAgICAgZS5jdXJyZW50VGFyZ2V0LnNyYyA9IGRlZmF1bHRBdmF0YXI7XG4gICAgICAgICAgICAgICAgICAgIH1cbiAgICAgICAgICAgICAgICB9fVxuICAgICAgICAgICAgLz5cbiAgICAgICAgPC9Cb3g+XG4gICAgKTtcbn07XG5cbmV4cG9ydCBkZWZhdWx0IEF2YXRhckNlbGw7XG4iLCJpbXBvcnQgUmVhY3QsIHsgdXNlU3RhdGUsIHVzZUVmZmVjdCB9IGZyb20gJ3JlYWN0JztcbmltcG9ydCB7IEJveCB9IGZyb20gJ0BhZG1pbmpzL2Rlc2lnbi1zeXN0ZW0nO1xuXG5jb25zdCBJbWFnZVByZXZpZXcgPSAocHJvcHMpID0+IHtcbiAgICBjb25zdCB7IHJlY29yZCwgcHJvcGVydHksIHdoZXJlIH0gPSBwcm9wczsgXG4gICAgaWYgKCFyZWNvcmQgfHwgIXJlY29yZC5wYXJhbXMgfHwgIXByb3BlcnR5KSByZXR1cm4gbnVsbDtcbiAgICBjb25zdCB2YWx1ZSA9IHJlY29yZC5wYXJhbXNbcHJvcGVydHkubmFtZV07XG5cbiAgICBjb25zdCBbaW1hZ2VVcmwsIHNldEltYWdlVXJsXSA9IHVzZVN0YXRlKG51bGwpO1xuICAgIGNvbnN0IFtsb2FkaW5nLCBzZXRMb2FkaW5nXSA9IHVzZVN0YXRlKHRydWUpO1xuXG4gICAgdXNlRWZmZWN0KCgpID0+IHtcbiAgICAgICAgaWYgKCF2YWx1ZSkge1xuICAgICAgICAgICAgc2V0TG9hZGluZyhmYWxzZSk7XG4gICAgICAgICAgICByZXR1cm47XG4gICAgICAgIH1cblxuICAgICAgICBpZiAodmFsdWUuc3RhcnRzV2l0aCgnaHR0cDovLycpIHx8IHZhbHVlLnN0YXJ0c1dpdGgoJ2h0dHBzOi8vJykpIHtcbiAgICAgICAgICAgIHNldEltYWdlVXJsKHZhbHVlKTtcbiAgICAgICAgICAgIHNldExvYWRpbmcoZmFsc2UpO1xuICAgICAgICAgICAgcmV0dXJuO1xuICAgICAgICB9XG5cbiAgICAgICAgY29uc3QgZmV0Y2hTaWduZWRVcmwgPSBhc3luYyAoKSA9PiB7XG4gICAgICAgICAgICB0cnkge1xuICAgICAgICAgICAgICAgIGNvbnN0IHJlc3BvbnNlID0gYXdhaXQgZmV0Y2goYC9hcGkvYWRtaW4vc2lnbmVkLXVybD9rZXk9JHtlbmNvZGVVUklDb21wb25lbnQodmFsdWUpfWApO1xuICAgICAgICAgICAgICAgIGlmIChyZXNwb25zZS5vaykge1xuICAgICAgICAgICAgICAgICAgICBjb25zdCBkYXRhID0gYXdhaXQgcmVzcG9uc2UuanNvbigpO1xuICAgICAgICAgICAgICAgICAgICBzZXRJbWFnZVVybChkYXRhLnVybCk7XG4gICAgICAgICAgICAgICAgfSBlbHNlIHtcbiAgICAgICAgICAgICAgICAgICAgY29uc29sZS5lcnJvcihcIkZhaWxlZCB0byBmZXRjaCBzaWduZWQgVVJMLlwiKTtcbiAgICAgICAgICAgICAgICB9XG4gICAgICAgICAgICB9IGNhdGNoIChlcnJvcikge1xuICAgICAgICAgICAgICAgIGNvbnNvbGUuZXJyb3IoXCJOZXR3b3JrIGVycm9yIGZldGNoaW5nIHNpZ25lZCBVUkw6XCIsIGVycm9yKTtcbiAgICAgICAgICAgIH0gZmluYWxseSB7XG4gICAgICAgICAgICAgICAgc2V0TG9hZGluZyhmYWxzZSk7XG4gICAgICAgICAgICB9XG4gICAgICAgIH07XG5cbiAgICAgICAgZmV0Y2hTaWduZWRVcmwoKTtcbiAgICB9LCBbdmFsdWVdKTtcblxuICAgIGlmIChsb2FkaW5nKSByZXR1cm4gPEJveCBzdHlsZT17eyBjb2xvcjogJyNGRkQ3MDAnLCBmb250U2l6ZTogJzEycHgnIH19PkxvYWRpbmcuLi48L0JveD47XG5cbiAgICBjb25zdCBpc0F2YXRhciA9IHByb3BlcnR5Lm5hbWUgPT09ICdwcm9maWxlSW1hZ2VLZXknIHx8IHByb3BlcnR5Lm5hbWUgPT09ICdjYXJkQXZhdGFyVXJsJyB8fCBwcm9wZXJ0eS5uYW1lID09PSAnYXZhdGFyJztcbiAgICBjb25zdCBkZWZhdWx0SW1hZ2UgPSBpc0F2YXRhciA/ICcvaW1hZ2VzL2RlZmF1bHQtYXZhdGFyLnBuZycgOiAnL2ltYWdlcy9kZWZhdWx0LWFwcC1pY29uLnBuZyc7XG4gICAgY29uc3QgZGlzcGxheVVybCA9IGltYWdlVXJsIHx8IGRlZmF1bHRJbWFnZTtcblxuICAgIGNvbnN0IHNpemUgPSB3aGVyZSA9PT0gJ2xpc3QnID8gJzQwcHgnIDogJzE1MHB4JztcbiAgICBjb25zdCByYWRpdXMgPSBpc0F2YXRhciA/ICc1MCUnIDogJzhweCc7XG5cbiAgICByZXR1cm4gKFxuICAgICAgICA8Qm94PlxuICAgICAgICAgICAgPGltZyBcbiAgICAgICAgICAgICAgICBzcmM9e2Rpc3BsYXlVcmx9IFxuICAgICAgICAgICAgICAgIGFsdD1cIlByZXZpZXdcIiBcbiAgICAgICAgICAgICAgICBzdHlsZT17eyBcbiAgICAgICAgICAgICAgICAgICAgd2lkdGg6IHNpemUsIFxuICAgICAgICAgICAgICAgICAgICBoZWlnaHQ6IHNpemUsIFxuICAgICAgICAgICAgICAgICAgICBib3JkZXJSYWRpdXM6IHJhZGl1cyxcbiAgICAgICAgICAgICAgICAgICAgb2JqZWN0Rml0OiAnY292ZXInLFxuICAgICAgICAgICAgICAgICAgICBiYWNrZ3JvdW5kQ29sb3I6ICcjMWExYTFhJyxcbiAgICAgICAgICAgICAgICAgICAgYm9yZGVyOiAnMXB4IHNvbGlkICMzMzMnXG4gICAgICAgICAgICAgICAgfX0gXG4gICAgICAgICAgICAgICAgb25FcnJvcj17KGUpID0+IHtcbiAgICAgICAgICAgICAgICAgICAgaWYgKGUuY3VycmVudFRhcmdldC5zcmMgIT09IGRlZmF1bHRJbWFnZSkge1xuICAgICAgICAgICAgICAgICAgICAgICAgZS5jdXJyZW50VGFyZ2V0LnNyYyA9IGRlZmF1bHRJbWFnZTtcbiAgICAgICAgICAgICAgICAgICAgfVxuICAgICAgICAgICAgICAgIH19XG4gICAgICAgICAgICAvPlxuICAgICAgICA8L0JveD5cbiAgICApO1xufTtcblxuZXhwb3J0IGRlZmF1bHQgSW1hZ2VQcmV2aWV3O1xuIiwiQWRtaW5KUy5Vc2VyQ29tcG9uZW50cyA9IHt9XG5BZG1pbkpTLmVudi5OT0RFX0VOViA9IFwicHJvZHVjdGlvblwiXG5pbXBvcnQgRGFzaGJvYXJkIGZyb20gJy4uL2NvbXBvbmVudHMvZGFzaGJvYXJkL0N1c3RvbURhc2hib2FyZCdcbkFkbWluSlMuVXNlckNvbXBvbmVudHMuRGFzaGJvYXJkID0gRGFzaGJvYXJkXG5pbXBvcnQgU2lkZWJhckJyYW5kaW5nIGZyb20gJy4uL2NvbXBvbmVudHMvZGFzaGJvYXJkL1NpZGViYXJCcmFuZGluZydcbkFkbWluSlMuVXNlckNvbXBvbmVudHMuU2lkZWJhckJyYW5kaW5nID0gU2lkZWJhckJyYW5kaW5nXG5pbXBvcnQgQWN0aW9uUmVkaXJlY3QgZnJvbSAnLi4vY29tcG9uZW50cy9hY3Rpb25zL0FjdGlvblJlZGlyZWN0J1xuQWRtaW5KUy5Vc2VyQ29tcG9uZW50cy5BY3Rpb25SZWRpcmVjdCA9IEFjdGlvblJlZGlyZWN0XG5pbXBvcnQgRG93bmxvYWRJbnNwZWN0b3IgZnJvbSAnLi4vY29tcG9uZW50cy9hY3Rpb25zL0Rvd25sb2FkSW5zcGVjdG9yJ1xuQWRtaW5KUy5Vc2VyQ29tcG9uZW50cy5Eb3dubG9hZEluc3BlY3RvciA9IERvd25sb2FkSW5zcGVjdG9yXG5pbXBvcnQgVmFyaWFudEJhZGdlIGZyb20gJy4uL2NvbXBvbmVudHMvY2VsbHMvVmFyaWFudEJhZGdlJ1xuQWRtaW5KUy5Vc2VyQ29tcG9uZW50cy5WYXJpYW50QmFkZ2UgPSBWYXJpYW50QmFkZ2VcbmltcG9ydCBBdmF0YXJDZWxsIGZyb20gJy4uL2NvbXBvbmVudHMvY2VsbHMvQXZhdGFyQ2VsbCdcbkFkbWluSlMuVXNlckNvbXBvbmVudHMuQXZhdGFyQ2VsbCA9IEF2YXRhckNlbGxcbmltcG9ydCBJbWFnZVByZXZpZXcgZnJvbSAnLi4vY29tcG9uZW50cy9jZWxscy9JbWFnZVByZXZpZXcnXG5BZG1pbkpTLlVzZXJDb21wb25lbnRzLkltYWdlUHJldmlldyA9IEltYWdlUHJldmlldyJdLCJuYW1lcyI6WyJhcGkiLCJBcGlDbGllbnQiLCJDIiwiYmciLCJzdXJmYWNlIiwic3VyZmFjZUFsdCIsImJvcmRlciIsImJvcmRlckhvdmVyIiwiZ29sZCIsImdvbGREaW0iLCJnb2xkR2xvdyIsImJsdWUiLCJncmVlbiIsInB1cnBsZSIsInJlZCIsIm9yYW5nZSIsInRleHQiLCJ0ZXh0TXV0ZWQiLCJ0ZXh0RGltIiwiUExBVEZPUk1fQ09MT1JTIiwiY2FyZFN0eWxlIiwiYWNjZW50Q29sb3IiLCJiYWNrZ3JvdW5kQ29sb3IiLCJib3JkZXJSYWRpdXMiLCJib3JkZXJMZWZ0IiwicGFkZGluZyIsInRyYW5zaXRpb24iLCJjdXJzb3IiLCJib3hTaXppbmciLCJBcmVhQ2hhcnQiLCJkYXRhIiwid2lkdGgiLCJoZWlnaHQiLCJjb2xvciIsImxlbmd0aCIsIm1heFZhbCIsIk1hdGgiLCJtYXgiLCJtYXAiLCJkIiwidmFsdWUiLCJwYWRYIiwicGFkWSIsImNoYXJ0VyIsImNoYXJ0SCIsInBvaW50cyIsImkiLCJ4IiwieSIsImxpbmVQYXRoIiwicCIsImpvaW4iLCJhcmVhUGF0aCIsImdyaWRMaW5lcyIsInBjdCIsImxhYmVsIiwicm91bmQiLCJzdGVwIiwiY2VpbCIsIlJlYWN0IiwiY3JlYXRlRWxlbWVudCIsInN0eWxlIiwib3ZlcmZsb3ciLCJ2aWV3Qm94IiwicHJlc2VydmVBc3BlY3RSYXRpbyIsImRpc3BsYXkiLCJtYXhXaWR0aCIsImlkIiwieDEiLCJ5MSIsIngyIiwieTIiLCJvZmZzZXQiLCJzdG9wQ29sb3IiLCJzdG9wT3BhY2l0eSIsImciLCJrZXkiLCJzdHJva2UiLCJzdHJva2VXaWR0aCIsInN0cm9rZURhc2hhcnJheSIsImZpbGwiLCJmb250U2l6ZSIsImZvbnRGYW1pbHkiLCJ0ZXh0QW5jaG9yIiwic3Ryb2tlTGluZWpvaW4iLCJzdHJva2VMaW5lY2FwIiwic2hvd0xhYmVsIiwiY3giLCJjeSIsInIiLCJEb251dENoYXJ0Iiwic2l6ZSIsInRvdGFsIiwicmVkdWNlIiwicyIsIm91dGVyUiIsImlubmVyUiIsImN1bUFuZ2xlIiwiUEkiLCJzbGljZXMiLCJhbmdsZSIsInN0YXJ0QW5nbGUiLCJlbmRBbmdsZSIsImNvcyIsInNpbiIsIml4MSIsIml5MSIsIml4MiIsIml5MiIsImxhcmdlQXJjIiwicGF0aCIsIm5hbWUiLCJhbGlnbkl0ZW1zIiwiZ2FwIiwiZmxleFdyYXAiLCJqdXN0aWZ5Q29udGVudCIsImZvbnRXZWlnaHQiLCJmbGV4RGlyZWN0aW9uIiwiZmxleFNocmluayIsIm1hcmdpbkxlZnQiLCJTdGF0Q2FyZCIsImljb24iLCJkZWx0YSIsImRlbHRhTGFiZWwiLCJCb3giLCJmbGV4IiwibWluV2lkdGgiLCJvbk1vdXNlRW50ZXIiLCJlIiwiY3VycmVudFRhcmdldCIsImJvcmRlckNvbG9yIiwidHJhbnNmb3JtIiwiYm94U2hhZG93Iiwib25Nb3VzZUxlYXZlIiwiYm9yZGVyTGVmdENvbG9yIiwibWFyZ2luQm90dG9tIiwiSWNvbiIsIlRleHQiLCJ0ZXh0VHJhbnNmb3JtIiwibGV0dGVyU3BhY2luZyIsIkgyIiwibWFyZ2luIiwidW5kZWZpbmVkIiwiQWN0aW9uQ2FyZCIsImNvdW50IiwicmVzb3VyY2VJZCIsImhyZWYiLCJ0ZXh0RGVjb3JhdGlvbiIsIkg1IiwiZm10RGF0ZSIsImR0IiwiRGF0ZSIsInRvTG9jYWxlRGF0ZVN0cmluZyIsIm1vbnRoIiwiZGF5IiwieWVhciIsInN0YXR1c0NvbG9yIiwibG93ZXIiLCJ0b0xvd2VyQ2FzZSIsIkN1c3RvbURhc2hib2FyZCIsInNldERhdGEiLCJ1c2VTdGF0ZSIsImxvYWRpbmciLCJzZXRMb2FkaW5nIiwiZXJyb3IiLCJzZXRFcnJvciIsInVzZUVmZmVjdCIsImdldERhc2hib2FyZCIsInRoZW4iLCJyZXNwb25zZSIsImNhdGNoIiwiZmV0Y2hFcnJvciIsImNvbnNvbGUiLCJtaW5IZWlnaHQiLCJ0ZXh0QWxpZ24iLCJib3JkZXJUb3BDb2xvciIsImFuaW1hdGlvbiIsInN0YXRzIiwiYWN0aW9uUmVxdWlyZWQiLCJtb2RzQnlQbGF0Zm9ybSIsInVzZXJHcm93dGhEYXRhIiwicmVjZW50VXNlcnMiLCJyZWNlbnRNb2RzIiwiZ3Jvd3RoQ2hhcnREYXRhIiwiZGF0ZSIsInVzZXJzIiwibm93IiwiZ3JlZXRpbmciLCJnZXRIb3VycyIsInBhZGRpbmdCb3R0b20iLCJib3JkZXJCb3R0b20iLCJ0ZXh0U2hhZG93IiwiYmFja2dyb3VuZCIsIm1hcmdpblRvcCIsImxpbmVIZWlnaHQiLCJ3ZWVrZGF5IiwidGl0bGUiLCJ0YXJnZXQiLCJyZWwiLCJ0b3RhbFVzZXJzIiwidG9Mb2NhbGVTdHJpbmciLCJuZXdVc2Vyc1RoaXNNb250aCIsInRvdGFsQm90QWNjb3VudHMiLCJ0b3RhbE1vZHMiLCJuZXdNb2RzVGhpc01vbnRoIiwidG90YWxEb3dubG9hZHMiLCJ0b3RhbFZpZXdzIiwiYm90Um9sZUFjY291bnRzIiwidG9vbEFjY291bnRzIiwicGVuZGluZ1JlcG9ydHMiLCJwZW5kaW5nQXBwcm92YWxzIiwib3BlblRpY2tldHMiLCJCYWRnZSIsIm92ZXJmbG93WCIsIldlYmtpdE92ZXJmbG93U2Nyb2xsaW5nIiwiYm9yZGVyQ29sbGFwc2UiLCJ1IiwidXNlcm5hbWUiLCJyb2xlIiwibSIsInRleHRPdmVyZmxvdyIsIndoaXRlU3BhY2UiLCJjYXRlZ29yeSIsInN0YXR1cyIsInBhZGRpbmdUb3AiLCJib3JkZXJUb3AiLCJTaWRlYmFyQnJhbmRpbmciLCJwb3NpdGlvbiIsImJvdHRvbSIsImxlZnQiLCJvcGFjaXR5Iiwic3JjIiwiYWx0Iiwib2JqZWN0Rml0IiwiZmlsdGVyIiwib25FcnJvciIsIkFjdGlvblJlZGlyZWN0IiwicHJvcHMiLCJyZWNvcmQiLCJhY3Rpb24iLCJzZW5kTm90aWNlIiwidXNlTm90aWNlIiwidXJsIiwicGFyYW1zIiwicmVkaXJlY3RVcmwiLCJhY3Rpb25OYW1lIiwicmVjSWQiLCJfaWQiLCJpc1ZhciIsImlzVmFyaWFudCIsIm1hc3RlcklkIiwibWFzdGVyRmlsZSIsInZ0SGFzaCIsInZpcnVzVG90YWxJZCIsInZ0QW5hbHlzaXMiLCJ2aXJ1c1RvdGFsQW5hbHlzaXNJZCIsImV4dFVybCIsImV4dGVybmFsRG93bmxvYWRVcmwiLCJkaXJlY3REb3dubG9hZFVybCIsImlzVXJsIiwiQm9vbGVhbiIsInN0YXJ0c1dpdGgiLCJmaWxlS2V5IiwicmF3IiwiY2xlYW4iLCJsYXN0SW5kZXhPZiIsInNsaWNlIiwiZW5jb2RlVVJJQ29tcG9uZW50IiwiYjY0Iiwid2luZG93IiwiYnRvYSIsInVuZXNjYXBlIiwidHJpbSIsInJlcGxhY2UiLCJtZXNzYWdlIiwidHlwZSIsImxvY2F0aW9uIiwib3BlbiIsInNldFRpbWVvdXQiLCJoaXN0b3J5IiwiYmFjayIsIkxvYWRlciIsIm10IiwidmFyaWFudCIsIkJ1dHRvbiIsIm9uQ2xpY2siLCJtYXJnaW5SaWdodCIsIkRvd25sb2FkSW5zcGVjdG9yIiwiY29waWVkIiwic2V0Q29waWVkIiwidmVyaWZ5aW5nIiwic2V0VmVyaWZ5aW5nIiwidmVyaWZpY2F0aW9uUmVzdWx0Iiwic2V0VmVyaWZpY2F0aW9uUmVzdWx0Iiwic2hvd0Rvd25sb2FkQ29uZmlybSIsInNldFNob3dEb3dubG9hZENvbmZpcm0iLCJmaWxlSWQiLCJmaWxlTmFtZSIsImZpbGVWZXJzaW9uIiwidmVyc2lvbiIsImZpbGVTaXplIiwiZXh0ZXJuYWxVcmwiLCJkaXJlY3RVcmwiLCJpc011bHRpUGFydCIsInByaW1hcnlEb3dubG9hZFVybCIsIm9yaWdpbiIsImhhbmRsZUNvcHkiLCJ1cmxUb0NvcHkiLCJuYXZpZ2F0b3IiLCJjbGlwYm9hcmQiLCJ3cml0ZVRleHQiLCJoYW5kbGVWZXJpZnlFbmRwb2ludCIsImNvbnRyb2xsZXIiLCJBYm9ydENvbnRyb2xsZXIiLCJ0aW1lb3V0SWQiLCJhYm9ydCIsImZldGNoIiwibWV0aG9kIiwic2lnbmFsIiwiaGVhZGVycyIsImNsZWFyVGltZW91dCIsImlzT2siLCJjb250ZW50VHlwZSIsImdldCIsImNvbnRlbnRMZW5ndGgiLCJzdGF0dXNUZXh0IiwidGltZXN0YW1wIiwidG9Mb2NhbGVUaW1lU3RyaW5nIiwiZXJyIiwiaGFuZGxlQ29uZmlybURvd25sb2FkIiwiaGFuZGxlQmFjayIsIm1iIiwid29yZEJyZWFrIiwiZGlzYWJsZWQiLCJwdCIsIlZhcmlhbnRCYWRnZSIsInByb3BlcnR5IiwicmVjb3JkSWQiLCJoYW5kbGVDbGljayIsInByZXZlbnREZWZhdWx0Iiwic3RvcFByb3BhZ2F0aW9uIiwiY2xhc3NOYW1lIiwiQXZhdGFyQ2VsbCIsIndoZXJlIiwiaW1hZ2VVcmwiLCJzZXRJbWFnZVVybCIsImhhc0Vycm9yIiwic2V0SGFzRXJyb3IiLCJmZXRjaFNpZ25lZFVybCIsIm9rIiwianNvbiIsImRlZmF1bHRBdmF0YXIiLCJJbWFnZVByZXZpZXciLCJpc0F2YXRhciIsImRlZmF1bHRJbWFnZSIsImRpc3BsYXlVcmwiLCJyYWRpdXMiLCJBZG1pbkpTIiwiVXNlckNvbXBvbmVudHMiLCJlbnYiLCJOT0RFX0VOViIsIkRhc2hib2FyZCJdLCJtYXBwaW5ncyI6Ijs7Ozs7OztFQUlBLE1BQU1BLEdBQUcsR0FBRyxJQUFJQyxpQkFBUyxFQUFFOztFQUUzQjtFQUNBLE1BQU1DLENBQUMsR0FBRztFQUNSQyxFQUFBQSxFQUFFLEVBQUUsU0FBUztFQUFFQyxFQUFBQSxPQUFPLEVBQUUsU0FBUztFQUFFQyxFQUFBQSxVQUFVLEVBQUUsU0FBUztFQUN4REMsRUFBQUEsTUFBTSxFQUFFLFNBQVM7RUFBRUMsRUFBQUEsV0FBVyxFQUFFLFNBQVM7RUFDekNDLEVBQUFBLElBQUksRUFBRSxTQUFTO0VBQUVDLEVBQUFBLE9BQU8sRUFBRSxzQkFBc0I7RUFBRUMsRUFBQUEsUUFBUSxFQUFFLHNCQUFzQjtFQUNsRkMsRUFBQUEsSUFBSSxFQUFFLFNBQVM7RUFBRUMsRUFBQUEsS0FBSyxFQUFFLFNBQVM7RUFBRUMsRUFBQUEsTUFBTSxFQUFFLFNBQVM7RUFBRUMsRUFBQUEsR0FBRyxFQUFFLFNBQVM7RUFBRUMsRUFBQUEsTUFBTSxFQUFFLFNBQVM7RUFDdkZDLEVBQUFBLElBQUksRUFBRSxTQUFTO0VBQUVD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
