{
    "name": "MCP SafeGuard Firewall",
    "version": "20.0.1.0.0",
    "category": "Technical/Security",
    "summary": "Human-in-the-Loop approval firewall, immutable SHA-256 audit log, and HMAC webhook executor for Odoo 20 native /mcp endpoint.",
    "description": "Protects Odoo 20's native /mcp endpoint from unapproved AI agent writes (invoice validation, outbound payments, price changes, record deletion, and high-value purchase orders). Managed edge proxy & approval plans available at https://safeguard.bigde.live/ ($49/$99/$149/mo billed via Paddle.com as Merchant of Record, 14-day refund policy). Independent software; not affiliated with Odoo S.A.",
    "author": "Yoggurin (BIGDE)",
    "website": "https://safeguard.bigde.live/",
    "support": "info@bigde.live",
    "license": "LGPL-3",
    "depends": ["base", "account", "purchase", "product", "mail"],
    "data": [
        "security/ir.model.access.csv",
        "views/safeguard_views.xml",
        "views/res_config_settings_views.xml",
    ],
    "images": [
        "static/description/banner.png",
        "static/description/screenshot_1.png",
        "static/description/screenshot_2.png",
    ],
    "installable": True,
    "application": True,
}
