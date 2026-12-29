//! Erweiterte Mehrsprachigkeit (FR, ES, ZH, JA neben DE/EN) via statischen JSON-Paketen.

use serde_json::{Value, json};

pub const SUPPORTED_LANGS: &[&str] = &["de", "en", "fr", "es", "zh", "ja"];

/// Prüft, ob ein Sprachcode unterstützt wird.
pub fn is_supported(code: &str) -> bool {
    let c = code.trim().to_ascii_lowercase();
    SUPPORTED_LANGS.contains(&c.as_str())
}

/// Vollständige Basis-UI-Labels für alle unterstützten Sprachen (Fallback: EN).
pub fn labels(code: &str) -> Value {
    match code.trim().to_ascii_lowercase().as_str() {
        "fr" => json!({
            "models": "Modèles", "settings": "Paramètres", "docs": "Documentation", "login": "Connexion",
            "logout": "Déconnexion", "register": "Inscription", "chat": "Chat", "compare": "Comparer",
            "rankings": "Classements", "keys": "Clés API", "credits": "Crédits", "activity": "Activité",
            "account": "Compte", "teams": "Équipes", "providers": "Fournisseurs", "users": "Utilisateurs",
            "logs": "Journaux", "payments": "Paiements", "enterprise": "Entreprise", "save": "Enregistrer",
            "cancel": "Annuler", "delete": "Supprimer", "edit": "Modifier", "create": "Créer",
            "search": "Rechercher", "filter": "Filtrer", "active": "Actif", "disabled": "Désactivé",
            "cost": "Coût", "tokens": "Jetons", "requests": "Requêtes", "errors": "Erreurs",
            "status": "Statut", "name": "Nom", "actions": "Actions", "back": "Retour"
        }),
        "es" => json!({
            "models": "Modelos", "settings": "Ajustes", "docs": "Documentación", "login": "Iniciar sesión",
            "logout": "Cerrar sesión", "register": "Registrarse", "chat": "Chat", "compare": "Comparar",
            "rankings": "Clasificaciones", "keys": "Claves API", "credits": "Créditos", "activity": "Actividad",
            "account": "Cuenta", "teams": "Equipos", "providers": "Proveedores", "users": "Usuarios",
            "logs": "Registros", "payments": "Pagos", "enterprise": "Empresa", "save": "Guardar",
            "cancel": "Cancelar", "delete": "Eliminar", "edit": "Editar", "create": "Crear",
            "search": "Buscar", "filter": "Filtrar", "active": "Activo", "disabled": "Desactivado",
            "cost": "Coste", "tokens": "Tokens", "requests": "Peticiones", "errors": "Errores",
            "status": "Estado", "name": "Nombre", "actions": "Acciones", "back": "Volver"
        }),
        "zh" => json!({
            "models": "模型", "settings": "设置", "docs": "文档", "login": "登录",
            "logout": "退出", "register": "注册", "chat": "对话", "compare": "对比",
            "rankings": "排行", "keys": "API 密钥", "credits": "额度", "activity": "活动",
            "account": "账户", "teams": "团队", "providers": "提供商", "users": "用户",
            "logs": "日志", "payments": "账单", "enterprise": "企业", "save": "保存",
            "cancel": "取消", "delete": "删除", "edit": "编辑", "create": "新建",
            "search": "搜索", "filter": "筛选", "active": "启用", "disabled": "禁用",
            "cost": "费用", "tokens": "Token", "requests": "请求", "errors": "错误",
            "status": "状态", "name": "名称", "actions": "操作", "back": "返回"
        }),
        "ja" => json!({
            "models": "モデル", "settings": "設定", "docs": "ドキュメント", "login": "ログイン",
            "logout": "ログアウト", "register": "登録", "chat": "チャット", "compare": "比較",
            "rankings": "ランキング", "keys": "API キー", "credits": "クレジット", "activity": "アクティビティ",
            "account": "アカウント", "teams": "チーム", "providers": "プロバイダ", "users": "ユーザー",
            "logs": "ログ", "payments": "支払い", "enterprise": "エンタープライズ", "save": "保存",
            "cancel": "キャンセル", "delete": "削除", "edit": "編集", "create": "作成",
            "search": "検索", "filter": "絞り込み", "active": "有効", "disabled": "無効",
            "cost": "コスト", "tokens": "トークン", "requests": "リクエスト", "errors": "エラー",
            "status": "状態", "name": "名前", "actions": "操作", "back": "戻る"
        }),
        "de" => json!({
            "models": "Modelle", "settings": "Einstellungen", "docs": "Doku", "login": "Anmelden",
            "logout": "Abmelden", "register": "Registrieren", "chat": "Chat", "compare": "Vergleich",
            "rankings": "Rankings", "keys": "API-Keys", "credits": "Guthaben", "activity": "Aktivität",
            "account": "Konto", "teams": "Teams", "providers": "Provider", "users": "Nutzer",
            "logs": "Logs", "payments": "Zahlungen", "enterprise": "Enterprise", "save": "Speichern",
            "cancel": "Abbrechen", "delete": "Löschen", "edit": "Bearbeiten", "create": "Erstellen",
            "search": "Suchen", "filter": "Filtern", "active": "Aktiv", "disabled": "Deaktiviert",
            "cost": "Kosten", "tokens": "Tokens", "requests": "Anfragen", "errors": "Fehler",
            "status": "Status", "name": "Name", "actions": "Aktionen", "back": "Zurück"
        }),
        _ => json!({
            "models": "Models", "settings": "Settings", "docs": "Docs", "login": "Sign in",
            "logout": "Sign out", "register": "Register", "chat": "Chat", "compare": "Compare",
            "rankings": "Rankings", "keys": "API Keys", "credits": "Credits", "activity": "Activity",
            "account": "Account", "teams": "Teams", "providers": "Providers", "users": "Users",
            "logs": "Logs", "payments": "Payments", "enterprise": "Enterprise", "save": "Save",
            "cancel": "Cancel", "delete": "Delete", "edit": "Edit", "create": "Create",
            "search": "Search", "filter": "Filter", "active": "Active", "disabled": "Disabled",
            "cost": "Cost", "tokens": "Tokens", "requests": "Requests", "errors": "Errors",
            "status": "Status", "name": "Name", "actions": "Actions", "back": "Back"
        }),
    }
}
