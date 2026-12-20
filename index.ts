import { createClient } from "npm:@supabase/supabase-js@2";

const url = Deno.env.get("SUPABASE_URL")!;
const secretKeys = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}");
const serviceKey = secretKeys.default || Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
if (!url || !serviceKey) throw new Error("Supabase server credentials missing");
const baseDb = createClient(url, serviceKey, { auth: { persistSession: false } });

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json"
};
const reply = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: cors });
const formatName = (value: string) => value.trim().replace(/\s+/g, " ").toLocaleLowerCase("pt-BR")
  .replace(/(^|[\s'-])(\p{L})/gu, (_match, separator, letter) => separator + letter.toLocaleUpperCase("pt-BR"));
const canonicalCategory = (value: unknown) => value === "Grupo" ? "ZAP" : String(value || "");
const isZapCategory = (value: unknown) => ["ZAP", "Grupo"].includes(String(value || ""));
const norm = (s: string) => s.normalize("NFD").replace(/[\u0300-\u036f]/g, "")
  .trim().toLowerCase().replace(/\s+/g, " ");
const blockedQueueNameKeys = new Set(["hemriquegol"]);
const autoApprovedZapNameList = [
  "Samuel Vinicios",
  "Anderson Vitor",
  "Pedro Neves",
  "Allyson Franca"
];
const autoApprovedZapNames = new Set(autoApprovedZapNameList.map(norm));


const SERVER_TABLES = new Set(["pelada_players","pelada_queue","pelada_adm_credentials","pelada_accounts","pelada_auth_sessions","pelada_name_access","pelada_removal_logs","pelada_system_movements","pelada_holidays","pelada_weekly_snapshots","pelada_push_subscriptions","pelada_sessions","pelada_attendance"]);
function scopedDb(serverId: string) {
  const wrap = (builder: any, table: string): any => new Proxy(builder, {
    get(target, prop) {
      if (prop === "then") return target.then?.bind(target);
      const method = Reflect.get(target, prop, target);
      if (typeof method !== "function") return method;
      if (prop === "select") return (...args: any[]) => wrap(method.apply(target,args).eq("server_id",serverId),table);
      if (prop === "insert" || prop === "upsert") return (rows: any, ...args: any[]) => {
        const attach = (row: any) => ({...row,server_id:serverId});
        const payload = Array.isArray(rows) ? rows.map(attach) : attach(rows);
        return wrap(method.call(target,payload,...args),table);
      };
      if (prop === "update" || prop === "delete") return (...args: any[]) => wrap(method.apply(target,args).eq("server_id",serverId),table);
      return (...args: any[]) => wrap(method.apply(target,args),table);
    }
  });
  return new Proxy(baseDb, {
    get(target, prop) {
      if (prop === "from") return (table: string) => {
        const builder = target.from(table);
        return SERVER_TABLES.has(table) ? wrap(builder,table) : builder;
      };
      if (prop === "rpc") return (name: string,args?: any) => target.rpc(name,name==="pelada_queue_status"?{...(args||{}),p_server_id:serverId}:args);
      const value = Reflect.get(target,prop,target);
      return typeof value === "function" ? value.bind(target) : value;
    }
  });
}

async function findPlayerByNameKey(targetKey: string, db: any) {
  const exact = await db.from("pelada_players")
    .select("id,name").eq("normalized_name", targetKey).maybeSingle();
  if (exact.error) throw exact.error;
  if (exact.data) return exact.data;
  const candidates = await db.from("pelada_players").select("id,name");
  if (candidates.error) throw candidates.error;
  return (candidates.data || []).find((player: any) => norm(player.name) === targetKey) || null;
}

const hex = (b: ArrayBuffer) =>
  Array.from(new Uint8Array(b)).map(x => x.toString(16).padStart(2, "0")).join("");


async function hashOwnerToken(token: string) {
  const bytes = new TextEncoder().encode(token);
  return hex(await crypto.subtle.digest("SHA-256", bytes));
}
function validOwnerToken(token: string) {
  return /^[a-f0-9-]{32,64}$/i.test(token);
}

async function verifyPin(pin: string, stored: string) {
  const parts = stored.split("$");
  if (parts.length !== 4 || parts[0] !== "pbkdf2") return false;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 500000) return false;
  const saltBytes = parts[2].match(/.{2}/g);
  if (!saltBytes || saltBytes.length !== 16) return false;
  const salt = new Uint8Array(saltBytes.map(x => parseInt(x, 16)));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(pin), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations, hash: "SHA-256" }, key, 256);
  const actual = hex(bits);
  if (actual.length !== parts[3].length) return false;
  let diff = 0;
  for (let i = 0; i < actual.length; i++) diff |= actual.charCodeAt(i) ^ parts[3].charCodeAt(i);
  return diff === 0;
}

async function addApprovedName(name: string, goalkeeper: boolean, db: any, category: "ADM" | "ZAP" | "Convidado" = "ZAP", ownerTokenHash: string | null = null, actorName: string | null = null, actorCategory: string | null = null) {
  const nameKey = norm(name);
  if (blockedQueueNameKeys.has(nameKey.split(" ")[0])) throw new Error("BLOCKED_QUEUE_NAME");
  let { data: existing, error: findError } = await db.from("pelada_players")
    .select("id,name,entry_category").eq("normalized_name", nameKey).maybeSingle();
  if (findError) throw findError;
  // Compatibilidade com cadastros antigos cujo normalized_name preservou acentos.
  if (!existing) {
    const { data: candidates, error: candidatesError } = await db.from("pelada_players")
      .select("id,name,entry_category");
    if (candidatesError) throw candidatesError;
    existing = (candidates || []).find((player: any) => norm(player.name) === nameKey) || null;
  }
  let playerId = existing?.id;
  if (playerId) {
    const { error: updatePlayerError } = await db.from("pelada_players")
      .update({ entry_category: category }).eq("id", playerId);
    if (updatePlayerError) throw updatePlayerError;
  } else {
    const { data: created, error } = await db.from("pelada_players")
      .insert({ name, entry_category: category }).select("id").single();
    if (error) throw error;
    playerId = created.id;
  }
  const { data: already, error: queueFindError } = await db.from("pelada_queue")
    .select("id").eq("player_id", playerId).maybeSingle();
  if (queueFindError) throw queueFindError;
  if (already) return false;
  const { error } = await db.from("pelada_queue").insert({ player_id: playerId, is_goalkeeper: goalkeeper, is_guest: category === "Convidado", owner_token_hash: ownerTokenHash });
  if (error) throw error;
  const { error: movementError } = await db.from("pelada_system_movements").insert({
    event_type: "entry", person_name: name, entry_category: category,
    actor_name: actorName || name, actor_category: actorCategory || category
  });
  if (movementError) throw movementError;
  return true;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return reply({ error: "Method not allowed" }, 405);
  try {
    const body = await req.json();
    const serverId = String(body.server_id || "");
    if (!/^servidor-(0[1-9]|10)$/.test(serverId)) return reply({ error: "Selecione um servidor válido." }, 400);
    const { data: server, error: serverError } = await baseDb.from("pelada_servers").select("id").eq("id", serverId).eq("active", true).maybeSingle();
    if (serverError) throw serverError;
    if (!server) return reply({ error: "Servidor inativo ou não encontrado." }, 404);
    const db = scopedDb(serverId);
    const action = String(body.action || "adm-entry");
    const name = formatName(String(body.name || ""));
    const pin = String(body.pin || "");
    const goalkeeper = body.is_goalkeeper === true;

    // Entrada ADM por seleção de nome: apenas nomes ativos cadastrados como ADM.
    // Atenção: sem autenticação individual, a seleção pública não comprova a identidade de quem escolheu o nome.
    if (action === "adm-entry-by-name") {
      const selectedName = String(body.name || "").trim();
      if (selectedName.length < 2) return reply({ error: "Selecione seu nome de ADM." }, 400);
      const ownerToken = String(body.owner_token || "");
      if (!validOwnerToken(ownerToken)) return reply({ error: "Registre seu nome de ADM neste aparelho primeiro." }, 401);
      const { data: admin, error: adminError } = await db.from("pelada_adm_credentials")
        .select("name_key,display_name,active")
        .eq("name_key", norm(selectedName)).eq("active", true).maybeSingle();
      if (adminError) throw adminError;
      if (!admin) return reply({ error: "Nome não encontrado entre os ADMs ativos." }, 403);
      const { data: registration, error: registrationError } = await db.from("pelada_name_access")
        .select("status,entry_category,owner_token_hash,display_name")
        .eq("normalized_name", norm(selectedName)).maybeSingle();
      if (registrationError) throw registrationError;
      if (!registration || registration.status !== "approved" || registration.entry_category !== "ADM")
        return reply({ error: "Registre seu nome de ADM antes de entrar na fila." }, 403);
      if (registration.owner_token_hash && registration.owner_token_hash !== await hashOwnerToken(ownerToken))
        return reply({ error: "Este ADM foi aprovado em outro aparelho. Use o aparelho do cadastro." }, 403);
      const added = await addApprovedName(admin.display_name, goalkeeper, db, "ADM");
      if (!added) return reply({ error: "Este ADM já está na lista." }, 409);
      return reply({ ok: true, name: admin.display_name, is_goalkeeper: goalkeeper });
    }

    // Entrada ADM antiga por código, mantida para compatibilidade com clientes antigos.
    if (action === "adm-entry-by-code") {
      if (!/^\d{4}$/.test(pin)) return reply({ error: "Informe o código individual de 4 dígitos." }, 400);
      const { data: admins, error: adminsError } = await db.from("pelada_adm_credentials")
        .select("name_key,display_name,pin_hash,failed_attempts,locked_until,active")
        .eq("active", true);
      if (adminsError) throw adminsError;
      const matches = [];
      for (const candidate of (admins || [])) {
        if (candidate.locked_until && new Date(candidate.locked_until).getTime() > Date.now()) continue;
        if (await verifyPin(pin, candidate.pin_hash)) matches.push(candidate);
      }
      if (matches.length === 0) return reply({ error: "Código de ADM inválido ou acesso temporariamente bloqueado." }, 401);
      if (matches.length > 1) return reply({ error: "Código duplicado. Solicite ao administrador um código exclusivo." }, 409);
      const admin = matches[0];
      const { error: resetError } = await db.from("pelada_adm_credentials")
        .update({ failed_attempts: 0, locked_until: null, updated_at: new Date().toISOString() })
        .eq("name_key", admin.name_key);
      if (resetError) throw resetError;
      const added = await addApprovedName(admin.display_name, goalkeeper, db, "ADM");
      if (!added) return reply({ error: "Este ADM já está na lista." }, 409);
      return reply({ ok: true, name: admin.display_name, is_goalkeeper: goalkeeper });
    }

    // Entrada ADM do formulário unificado: valida o PIN individual de 4 dígitos.
    if (action === "check-code" || action === "adm-entry") {
      const pinLengthValid = action === "adm-entry" ? /^\d{4}$/.test(pin) : /^\d{4}$/.test(pin);
      if (name.length < 2 || !pinLengthValid) return reply({ error: "Informe o nome do ADM e o código individual de 4 dígitos." }, 400);
      const nameKey = norm(name);
      const { data: admin, error: adminError } = await db.from("pelada_adm_credentials")
        .select("name_key,display_name,pin_hash,failed_attempts,locked_until,active")
        .eq("name_key", nameKey).maybeSingle();
      if (adminError) throw adminError;
      if (!admin || !admin.active) return reply({ error: "Nome de ADM ou código inválido." }, 401);
      if (admin.locked_until && new Date(admin.locked_until).getTime() > Date.now())
        return reply({ error: "Muitas tentativas. Aguarde 15 minutos e tente novamente." }, 429);
      const validPin = await verifyPin(pin, admin.pin_hash);
      if (!validPin) {
        const attempts = Number(admin.failed_attempts || 0) + 1;
        const lockedUntil = attempts >= 5 ? new Date(Date.now() + 15 * 60 * 1000).toISOString() : null;
        const { error: attemptError } = await db.from("pelada_adm_credentials").update({
          failed_attempts: attempts, locked_until: lockedUntil, updated_at: new Date().toISOString()
        }).eq("name_key", admin.name_key);
        if (attemptError) throw attemptError;
        return reply({ error: attempts >= 5 ? "Muitas tentativas. Acesso bloqueado por 15 minutos." : "Código individual incorreto." }, 401);
      }
      const { error: resetError } = await db.from("pelada_adm_credentials")
        .update({ failed_attempts: 0, locked_until: null, updated_at: new Date().toISOString() })
        .eq("name_key", admin.name_key);
      if (resetError) throw resetError;
      if (action === "check-code") return reply({ valid: true, name: admin.display_name });
      const added = await addApprovedName(admin.display_name, goalkeeper, db, "ADM");
      if (!added) return reply({ error: "Este ADM já está na lista." }, 409);
      return reply({ ok: true, name: admin.display_name, is_goalkeeper: goalkeeper });
    }

    if (action === "public-remove-entry") {
      const targetName = String(body.name || "").trim();
      if (targetName.length < 2 || targetName.length > 60)
        return reply({ error: "Selecione um nome válido para retirar da fila." }, 400);
      const player = await findPlayerByNameKey(norm(targetName), db);
      if (!player) return reply({ error: "Nome não encontrado." }, 404);
      const { data: queued, error: queueError } = await db.from("pelada_queue")
        .select("id").eq("player_id", player.id).maybeSingle();
      if (queueError) throw queueError;
      if (!queued) return reply({ error: "Este nome não está na fila." }, 404);
      const { error: deleteError } = await db.from("pelada_queue").delete().eq("id", queued.id);
      if (deleteError) throw deleteError;
      return reply({ ok: true, name: player.name });
    }

    if (action === "public-state") {
      const { data: queue, error: queueError } = await db.from("pelada_queue")
        .select("id,is_goalkeeper,is_guest,arrived_at,player:pelada_players(name,entry_category)")
        .order("arrived_at", { ascending: true });
      if (queueError) throw queueError;
      const { data: catalog, error: catalogError } = await db.from("pelada_players")
        .select("name").order("name", { ascending: true }).limit(1000);
      if (catalogError) throw catalogError;
      return reply({ ok: true, queue: queue || [], catalog: catalog || [] });
    }

    if (action === "register-player") {
      const adminName = String(body.admin_name || "").trim();
      const nameParts = name.split(/\s+/).filter(Boolean);
      if (name.length < 5 || name.length > 60 || nameParts.length < 2)
        return reply({ error: "Digite nome e sobrenome válidos para cadastrar." }, 400);
      if (adminName.length < 2 || !/^\d{8}$/.test(pin))
        return reply({ error: "Somente ADMs podem cadastrar nomes. Informe seu nome de ADM e o código individual de 8 dígitos." }, 400);
      const { data: registrar, error: registrarError } = await db.from("pelada_adm_credentials")
        .select("name_key,display_name,pin_hash,failed_attempts,locked_until,active")
        .eq("name_key", norm(adminName)).maybeSingle();
      if (registrarError) throw registrarError;
      if (!registrar || !registrar.active)
        return reply({ error: "Acesso negado. Somente um ADM ativo pode cadastrar nomes." }, 403);
      if (registrar.locked_until && new Date(registrar.locked_until).getTime() > Date.now())
        return reply({ error: "Muitas tentativas. Aguarde 15 minutos e tente novamente." }, 429);
      const validRegistrarPin = await verifyPin(pin, registrar.pin_hash);
      if (!validRegistrarPin) {
        const attempts = Number(registrar.failed_attempts || 0) + 1;
        const lockedUntil = attempts >= 5 ? new Date(Date.now() + 15 * 60 * 1000).toISOString() : null;
        const { error: attemptError } = await db.from("pelada_adm_credentials").update({
          failed_attempts: attempts, locked_until: lockedUntil, updated_at: new Date().toISOString()
        }).eq("name_key", registrar.name_key);
        if (attemptError) throw attemptError;
        return reply({ error: attempts >= 5 ? "Muitas tentativas. Acesso bloqueado por 15 minutos." : "Código individual do ADM incorreto." }, 401);
      }
      const { error: resetError } = await db.from("pelada_adm_credentials")
        .update({ failed_attempts: 0, locked_until: null, updated_at: new Date().toISOString() })
        .eq("name_key", registrar.name_key);
      if (resetError) throw resetError;
      const nameKey = norm(name);
      const { data: reserved, error: reservedError } = await db.from("pelada_adm_credentials")
        .select("display_name").eq("name_key", nameKey).eq("active", true).maybeSingle();
      if (reservedError) throw reservedError;
      if (reserved) return reply({ ok: true, existed: true, name: reserved.display_name, registered_by: registrar.display_name });
      const existing = await findPlayerByNameKey(nameKey, db);
      if (existing) return reply({ ok: true, existed: true, name: existing.name, registered_by: registrar.display_name });
      const { data: created, error: createError } = await db.from("pelada_players")
        .insert({ name, entry_category: "ZAP" }).select("id,name").single();
      if (createError) throw createError;
      return reply({ ok: true, existed: false, name: created.name, registered_by: registrar.display_name });
    }

    if (action === "request-name-registration") {
      const nameParts = name.split(/\s+/).filter(Boolean);
      if (name.length < 5 || name.length > 60 || nameParts.length < 2)
        return reply({ error: "Digite nome e sobrenome válidos." }, 400);
      const requestedCategory = canonicalCategory(body.entry_category || "ZAP");
      if (!["ZAP", "ADM"].includes(requestedCategory))
        return reply({ error: "Somente ZAP e ADM usam REGISTRAR NOME. Convidados entram diretamente." }, 400);
      const ownerToken = String(body.owner_token || "");
      if (!validOwnerToken(ownerToken)) return reply({ error: "Identificação deste aparelho inválida." }, 401);
      const nameKey = norm(name);
      const { data: reserved, error: reservedError } = await db.from("pelada_adm_credentials")
        .select("display_name").eq("name_key", nameKey).eq("active", true).maybeSingle();
      if (reservedError) throw reservedError;
      if (requestedCategory === "ADM" && !reserved)
        return reply({ error: "A categoria ADM é exclusiva dos nomes oficiais cadastrados como administradores." }, 403);
      if (requestedCategory === "ZAP" && reserved)
        return reply({ error: "Este nome pertence a um ADM. Selecione a categoria ADM." }, 403);
      const ownerTokenHash = await hashOwnerToken(ownerToken);
      const { data: prior, error: priorError } = await db.from("pelada_name_access")
        .select("status,display_name,owner_token_hash,entry_category")
        .eq("normalized_name", nameKey).maybeSingle();
      if (priorError) throw priorError;
      if (prior?.owner_token_hash && prior.owner_token_hash !== ownerTokenHash)
        return reply({ error: "Este nome já está vinculado a outro aparelho." }, 409);
      if (prior?.entry_category && prior.entry_category !== requestedCategory && prior.status === "approved")
        return reply({ error: "Este nome já está registrado em outra categoria." }, 409);
      const storedName = reserved?.display_name || prior?.display_name || name;

      // Aprovação automática: todo cadastro ZAP válido é aprovado imediatamente.
      // ADM continua restrito aos nomes oficiais; convidados entram pela entrada própria.
      if (requestedCategory === "ZAP" && prior?.status === "approved" && isZapCategory(prior.entry_category))
        return reply({ ok:true, name:storedName, entry_category:"ZAP", status:"approved", automatic:false });

      const { data: existingPlayers, error: playersError } = await db.from("pelada_players")
        .select("id,name").eq("normalized_name", nameKey);
      if (playersError) throw playersError;
      let player = (existingPlayers || [])[0] || null;
      if (!player) {
        const { data: candidates, error: candidatesError } = await db.from("pelada_players").select("id,name");
        if (candidatesError) throw candidatesError;
        player = (candidates || []).find((item:any) => norm(item.name) === nameKey) || null;
      }
      if (player) {
        const { error: updatePlayerError } = await db.from("pelada_players")
          .update({ entry_category: requestedCategory }).eq("id", player.id);
        if (updatePlayerError) throw updatePlayerError;
      } else {
        const { error: insertPlayerError } = await db.from("pelada_players")
          .insert({ name: storedName, entry_category: requestedCategory });
        if (insertPlayerError) throw insertPlayerError;
      }
      const { error: registrationError } = await db.from("pelada_name_access").upsert({
        normalized_name:nameKey, display_name:storedName, status:"approved",
        is_goalkeeper:false, requested_at:prior?.status === "approved" ? undefined : new Date().toISOString(),
        decided_at:new Date().toISOString(), decided_by:"Registro automático",
        entry_category:requestedCategory, owner_token_hash:ownerTokenHash
      }, { onConflict:"server_id,normalized_name" });
      if (registrationError) throw registrationError;
      return reply({ ok:true, name:storedName, entry_category:requestedCategory, status:"approved", automatic:true, existed:!!prior });
    }

    // ZAP só entra na fila depois da aprovação registrada pelo ADM.

    if (action === "public-entry") {
      const nameParts = name.split(/\s+/).filter(Boolean);
      const hasFirstAndLast = nameParts.length >= 2 && /\p{L}/u.test(nameParts[0]) && /\p{L}/u.test(nameParts[nameParts.length - 1]);
      if (name.length < 2 || name.length > 60 || !hasFirstAndLast)
        return reply({ error: "Digite nome e sobrenome válidos." }, 400);
      const { data: statusData, error: statusError } = await db.rpc("pelada_queue_status");
      if (statusError) throw statusError;
      const status = Array.isArray(statusData) ? statusData[0] : statusData;
      if (status && status.is_open === false) return reply({ error: "A lista está encerrada no momento." }, 409);
      // Todas as pessoas entram como convidadas; não existe ADM, ZAP ou aprovação.
      const added = await addApprovedName(name, goalkeeper, db, "Convidado", null, name, "Convidado");
      if (!added) return reply({ error: "Este nome já está na fila." }, 409);
      return reply({ ok:true, name, status:"entered", entry_category:"Convidado" });
    }

    // Retirada pública: qualquer visitante pode remover qualquer nome da fila.
    // A ação registra a retirada como pública, sem conceder identidade ou privilégios ADM.
    if (action === "public-remove-any-entry") {
      const queueId = String(body.queue_id || "");
      if (!/^[0-9a-f-]{36}$/i.test(queueId))
        return reply({ error: "Selecione uma pessoa válida da fila." }, 400);
      const { data: queued, error: queueError } = await db.from("pelada_queue")
        .select("id,player:pelada_players(name)").eq("id", queueId).maybeSingle();
      if (queueError) throw queueError;
      if (!queued) return reply({ error: "Esta pessoa não está mais na fila." }, 404);
      const playerName = queued.player?.name || "Participante";
      const { error: deleteError } = await db.from("pelada_queue").delete().eq("id", queueId);
      if (deleteError) throw deleteError;
      const { error: logError } = await db.from("pelada_removal_logs").insert({
        admin_name: "Público", player_name: playerName, actor_category: "Público", server_id: serverId
      });
      if (logError) throw logError;
      return reply({ ok: true, removed: true, actor: "Público", name: playerName, actor_category: "Público" });
    }

    // A pessoa só consulta e retira nomes vinculados ao token privado do próprio aparelho.
    if (action === "public-owned-entries" || action === "public-remove-owned-entry") {
      const ownerToken = String(body.owner_token || "");
      if (!validOwnerToken(ownerToken)) return reply({ error: "Identificação deste aparelho inválida. Registre seu nome novamente." }, 401);
      const ownerTokenHash = await hashOwnerToken(ownerToken);
      if (action === "public-owned-entries") {
        const { data: rows, error: rowsError } = await db.from("pelada_queue")
          .select("id,is_goalkeeper,is_guest,arrived_at,player:pelada_players(name)")
          .eq("owner_token_hash", ownerTokenHash).order("arrived_at", { ascending: true });
        if (rowsError) throw rowsError;
        return reply({ ok: true, entries: rows || [] });
      }
      const queueId = String(body.queue_id || "");
      if (!/^[0-9a-f-]{36}$/i.test(queueId)) return reply({ error: "Selecione um nome válido da sua lista." }, 400);
      const { data: queued, error: queueError } = await db.from("pelada_queue")
        .select("id,player_id,player:pelada_players(name)")
        .eq("id", queueId).eq("owner_token_hash", ownerTokenHash).maybeSingle();
      if (queueError) throw queueError;
      if (!queued) return reply({ error: "Você só pode retirar seu próprio nome ou convidados adicionados por este aparelho." }, 403);
      const { error: deleteError } = await db.from("pelada_queue").delete()
        .eq("id", queueId).eq("owner_token_hash", ownerTokenHash);
      if (deleteError) throw deleteError;
      const playerName = queued.player?.name || "Participante";
      const actorName = String(body.actor_name || "Responsável pelo cadastro").trim().slice(0, 60) || "Responsável pelo cadastro";
      const { error: logError } = await db.from("pelada_removal_logs").insert({
        admin_name: actorName, player_name: playerName, server_id: serverId
      });
      if (logError) throw logError;
      return reply({ ok: true, removed: true, name: playerName });
    }

    // Ações públicas limitadas à entrada e retirada do ADM selecionado na fila.
    // As demais operações administrativas continuam exigindo PIN.
    if (action === "adm-public-entry") {
      const nameKey = norm(name);
      if (name.length < 2) return reply({ error: "Selecione um ADM válido." }, 400);
      const { data: selectedAdmin, error: selectedAdminError } = await db.from("pelada_adm_credentials")
        .select("display_name").eq("name_key", nameKey).eq("active", true).maybeSingle();
      if (selectedAdminError) throw selectedAdminError;
      if (!selectedAdmin) return reply({ error: "ADM não encontrado ou inativo." }, 403);
      const { data: statusData, error: statusError } = await db.rpc("pelada_queue_status");
      if (statusError) throw statusError;
      const status = Array.isArray(statusData) ? statusData[0] : statusData;
      
      const added = await addApprovedName(selectedAdmin.display_name, goalkeeper, db, "ADM");
      if (!added) return reply({ error: "Este ADM já está na lista." }, 409);
      return reply({ ok: true, name: selectedAdmin.display_name, is_goalkeeper: goalkeeper });
    }

    if (action === "adm-public-remove") {
      return reply({ error: "A retirada pública só permite remover seu próprio nome e os convidados vinculados ao seu aparelho." }, 403);
    }

    // Retirada pelo painel: exige nome e PIN individual de um ADM.
    // Um ADM só pode retirar o próprio nome; qualquer ADM autenticado pode retirar jogador comum.
    if (action === "remove-queue-player-by-name") {
      const target = String(body.target_name || "").trim();
      const targetKey = norm(target);
      const nameParts = target.split(/\s+/).filter(Boolean);
      if (nameParts.length < 2 || target.length > 60) return reply({ error: "Digite nome e sobrenome válidos." }, 400);
      if (name.length < 2 || !/^\d{8}$/.test(pin)) return reply({ error: "Selecione seu nome de ADM e informe o código individual de 8 dígitos." }, 400);

      const { data: actor, error: actorError } = await db.from("pelada_adm_credentials")
        .select("name_key,display_name,pin_hash,failed_attempts,locked_until,active")
        .eq("name_key", norm(name)).maybeSingle();
      if (actorError) throw actorError;
      if (!actor || !actor.active) return reply({ error: "Administrador não encontrado ou inativo." }, 401);
      if (actor.locked_until && new Date(actor.locked_until).getTime() > Date.now())
        return reply({ error: "Muitas tentativas. Aguarde 15 minutos e tente novamente." }, 429);

      const validPin = await verifyPin(pin, actor.pin_hash);
      if (!validPin) {
        const attempts = Number(actor.failed_attempts || 0) + 1;
        const lockedUntil = attempts >= 5 ? new Date(Date.now() + 15 * 60 * 1000).toISOString() : null;
        const { error: attemptError } = await db.from("pelada_adm_credentials").update({
          failed_attempts: attempts, locked_until: lockedUntil, updated_at: new Date().toISOString()
        }).eq("name_key", actor.name_key);
        if (attemptError) throw attemptError;
        return reply({ error: attempts >= 5 ? "Muitas tentativas. Acesso bloqueado por 15 minutos." : "Código individual incorreto." }, 401);
      }

      const { error: resetError } = await db.from("pelada_adm_credentials")
        .update({ failed_attempts: 0, locked_until: null, updated_at: new Date().toISOString() })
        .eq("name_key", actor.name_key);
      if (resetError) throw resetError;

      const { data: targetAdmin, error: targetAdminError } = await db.from("pelada_adm_credentials")
        .select("name_key,display_name,active").eq("name_key", targetKey).eq("active", true).maybeSingle();
      if (targetAdminError) throw targetAdminError;

      const player = await findPlayerByNameKey(targetKey, db);
      if (!player) return reply({ error: "Jogador não encontrado." }, 404);
      const { data: queued, error: queueError } = await db.from("pelada_queue")
        .select("id").eq("player_id", player.id).maybeSingle();
      if (queueError) throw queueError;
      if (!queued) return reply({ error: "Este nome não está na lista atual." }, 404);

      const { error: deleteError } = await db.from("pelada_queue").delete().eq("id", queued.id);
      if (deleteError) throw deleteError;
      const { error: logError } = await db.from("pelada_removal_logs").insert({
        admin_name: actor.display_name, player_name: player.name, actor_category: "ADM"
      });
      if (logError) throw logError;
      return reply({ ok: true, admin: actor.display_name, name: player.name });
    }

    // Jogadores comuns aceitam o PIN individual de qualquer ADM.
    // Para retirar um ADM, somente o PIN individual do próprio ADM-alvo é aceito.
    if (action === "remove-queue-player") {
      const target = String(body.target_name || "").trim();
      const targetKey = norm(target);
      if (target.length < 2) return reply({ error: "Nome inválido." }, 400);
      if (!/^\d{8}$/.test(pin)) return reply({ error: "Digite o código de 8 dígitos." }, 400);
      const { data: targetAdmin, error: targetAdminError } = await db.from("pelada_adm_credentials")
        .select("name_key,display_name,active").eq("name_key", targetKey).eq("active", true).maybeSingle();
      if (targetAdminError) throw targetAdminError;
      const { data: activeAdmins, error: activeAdminsError } = await db.from("pelada_adm_credentials")
        .select("name_key,display_name,pin_hash,locked_until,active").eq("active", true);
      if (activeAdminsError) throw activeAdminsError;
      const matches = [];
      for (const candidate of (activeAdmins || [])) {
        if (candidate.locked_until && new Date(candidate.locked_until).getTime() > Date.now()) continue;
        if (await verifyPin(pin, candidate.pin_hash)) matches.push(candidate);
      }
      let actor;
      if (targetAdmin) {
        if (matches.length !== 1) return reply({ error: matches.length > 1 ? "Código compartilhado entre administradores. Cada ADM precisa ter um código exclusivo." : "Código individual do ADM incorreto ou acesso temporariamente bloqueado." }, 401);
        actor = matches[0];

      } else {
        if (matches.length !== 1) return reply({ error: matches.length > 1 ? "Código compartilhado entre administradores. Cada ADM precisa ter um código exclusivo." : "Código individual de ADM incorreto ou acesso temporariamente bloqueado." }, 401);
        actor = matches[0];
      }
      const player = await findPlayerByNameKey(targetKey, db);
      if (!player) return reply({ error: "Jogador não encontrado." }, 404);
      const { data: queued, error: queueError } = await db.from("pelada_queue")
        .select("id").eq("player_id", player.id).maybeSingle();
      if (queueError) throw queueError;
      if (!queued) return reply({ error: "Este nome não está na lista atual." }, 404);
      const { error: deleteError } = await db.from("pelada_queue").delete().eq("id", queued.id);
      if (deleteError) throw deleteError;
      const { error: logError } = await db.from("pelada_removal_logs").insert({
        admin_name: actor.display_name, player_name: player.name, actor_category: "ADM"
      });
      if (logError) throw logError;
      return reply({ ok: true, admin: actor.display_name, name: player.name });
    }
    // A ação antiga também exige que o ADM autentique a própria retirada.
    if (action === "remove-admin-player") {
      const target = String(body.target_name || "").trim();
      const targetKey = norm(target);
      if (target.length < 2) return reply({ error: "Nome do ADM inválido." }, 400);
      if (!/^\d{8}$/.test(pin)) return reply({ error: "Digite o código ADM de 8 dígitos." }, 400);
      const { data: targetAdmin, error: targetAdminError } = await db.from("pelada_adm_credentials")
        .select("name_key,display_name,active").eq("name_key", targetKey).eq("active", true).maybeSingle();
      if (targetAdminError) throw targetAdminError;
      if (!targetAdmin) return reply({ error: "Este nome não corresponde a um ADM ativo." }, 403);
      const { data: activeAdmins, error: activeAdminsError } = await db.from("pelada_adm_credentials")
        .select("name_key,display_name,pin_hash,locked_until,active").eq("active", true);
      if (activeAdminsError) throw activeAdminsError;
      const matches = [];
      for (const candidate of (activeAdmins || [])) {
        if (candidate.locked_until && new Date(candidate.locked_until).getTime() > Date.now()) continue;
        if (await verifyPin(pin, candidate.pin_hash)) matches.push(candidate);
      }
      if (matches.length !== 1) return reply({ error: matches.length > 1 ? "Código compartilhado entre administradores. Cada ADM precisa ter um código exclusivo." : "Código individual do ADM incorreto ou acesso temporariamente bloqueado." }, 401);
      const actor = matches[0];

      const player = await findPlayerByNameKey(targetKey, db);
      if (!player) return reply({ error: "Administrador não encontrado na lista de jogadores." }, 404);
      const { data: queued, error: queueError } = await db.from("pelada_queue")
        .select("id").eq("player_id", player.id).maybeSingle();
      if (queueError) throw queueError;
      if (!queued) return reply({ error: "Este administrador não está na lista atual." }, 404);
      const { error: deleteError } = await db.from("pelada_queue").delete().eq("id", queued.id);
      if (deleteError) throw deleteError;
      const { error: logError } = await db.from("pelada_removal_logs").insert({
        admin_name: actor.display_name, player_name: player.name, actor_category: "ADM"
      });
      if (logError) throw logError;
      return reply({ ok: true, admin: actor.display_name, name: player.name });
    }

    // O histórico de retiradas é somente leitura e fica visível sem login.
    if (action === "list-name-activity") {
      const [{ data, error }, { data: movements, error: movementsError }] = await Promise.all([
        db.from("pelada_name_access")
          .select("display_name,status,requested_at,decided_at,decided_by,entry_category")
          .order("requested_at", { ascending: false }).limit(100),
        db.from("pelada_system_movements")
          .select("event_type,person_name,occurred_at,entry_category,actor_name,actor_category")
          .in("event_type", ["entry","entry_denied"]).order("occurred_at", { ascending: false }).limit(150)
      ]);
      if (error) throw error;
      if (movementsError) throw movementsError;
      return reply({ records: data || [], movements: movements || [] });
    }
    if (action === "list-removal-logs") {
      const { data, error } = await db.from("pelada_removal_logs")
        .select("admin_name,player_name,removed_at,actor_category").order("removed_at", { ascending: false }).limit(100);
      if (error) throw error;
      return reply({ logs: data || [] });
    }
    // Lista pública somente os nomes ZAP aprovados, sem expor tokens ou dados de cadastro.
    if (action === "list-approved-zap-names") {
      const { data, error } = await db.from("pelada_name_access")
        .select("display_name,decided_at")
        .eq("status", "approved").in("entry_category", ["ZAP", "Grupo"])
        .order("decided_at", { ascending: false }).limit(500);
      if (error) throw error;
      const byName = new Map<string, { display_name: string; decided_at: string | null }>();
      for (const item of data || []) {
        // José permanece oculto; José Dantas fica visível na seleção pública do ZAP.
        if (norm(item.display_name) === "jose") continue;
        byName.set(norm(item.display_name), {
          display_name: item.display_name,
          decided_at: item.decided_at || null
        });
      }
      // Os quatro nomes pré-aprovados também aparecem antes do primeiro acesso.
      for (const presetName of autoApprovedZapNameList) {
        if (!byName.has(norm(presetName))) {
          byName.set(norm(presetName), { display_name: presetName, decided_at: null });
        }
      }
      return reply({ names: [...byName.values()] });
    }

    const nameKey = norm(name);
    const { data: admin, error: adminError } = await db.from("pelada_adm_credentials")
      .select("name_key,display_name,active").eq("name_key",nameKey).maybeSingle();
    if (adminError) throw adminError;
    if (!admin || !admin.active) return reply({error:"Este nome não possui cadastro ADM ativo."},401);
    const ownerToken = String(body.owner_token || "");
    if (!validOwnerToken(ownerToken)) return reply({error:"Identificação deste aparelho inválida. Registre seu ADM neste aparelho."},401);
    const ownerTokenHash = await hashOwnerToken(ownerToken);
    const { data: admAccess, error: accessError } = await db.from("pelada_name_access")
      .select("status,entry_category,owner_token_hash")
      .eq("normalized_name",nameKey).maybeSingle();
    if (accessError) throw accessError;
    if (!admAccess || admAccess.status !== "approved" || admAccess.entry_category !== "ADM" ||
        !admAccess.owner_token_hash || admAccess.owner_token_hash !== ownerTokenHash)
      return reply({error:"O ADM precisa estar registrado e aprovado neste aparelho para acessar esta área."},403);

    if (action === "list-zap-access") {
      const [{ data: pending, error: pendingError }, { data: approved, error: approvedError }] = await Promise.all([
        db.from("pelada_name_access").select("display_name,requested_at,status,entry_category")
          .eq("status","pending").eq("entry_category","ZAP").order("requested_at",{ascending:true}).limit(100),
        db.from("pelada_name_access").select("display_name,requested_at,status,entry_category")
          .eq("status","approved").in("entry_category",["ZAP","Grupo"]).order("display_name",{ascending:true}).limit(200)
      ]);
      if (pendingError) throw pendingError;
      if (approvedError) throw approvedError;
      return reply({ pending:pending || [], approved:approved || [], admin:admin.display_name });
    }
    if (action === "decide-zap-access") {
      const targetName = formatName(String(body.target_name || ""));
      const targetKey = norm(targetName);
      const decision = String(body.decision || "");
      if (targetKey.length < 3 || !["approve","reject"].includes(decision))
        return reply({ error:"Solicitação ou decisão inválida." },400);
      const { data: target, error: targetError } = await db.from("pelada_name_access")
        .select("display_name,status,entry_category").eq("normalized_name",targetKey).maybeSingle();
      if (targetError) throw targetError;
      if (!target || target.status !== "pending" || target.entry_category !== "ZAP")
        return reply({ error:"Este cadastro não está mais aguardando aprovação." },409);
      const nextStatus = decision === "approve" ? "approved" : "rejected";
      const { error: updateAccessError } = await db.from("pelada_name_access").update({
        status:nextStatus, decided_at:new Date().toISOString(), decided_by:admin.display_name
      }).eq("normalized_name",targetKey).eq("status","pending");
      if (updateAccessError) throw updateAccessError;
      if (decision === "reject") {
        const { error: movementError } = await db.from("pelada_system_movements").insert({
          event_type:"entry_denied", person_name:target.display_name, entry_category:"ZAP",
          actor_name:admin.display_name, actor_category:"ADM"
        });
        if (movementError) throw movementError;
      }
      if (decision === "approve") {
        const { data: existing, error: findError } = await db.from("pelada_players")
          .select("id").eq("normalized_name",targetKey).maybeSingle();
        if (findError) throw findError;
        if (existing) {
          const { error } = await db.from("pelada_players").update({entry_category:"ZAP"}).eq("id",existing.id);
          if (error) throw error;
        } else {
          const { error } = await db.from("pelada_players").insert({name:target.display_name,entry_category:"ZAP"});
          if (error) throw error;
        }
      }
      return reply({ok:true,status:nextStatus,name:target.display_name,decided_by:admin.display_name});
    }
    if (action === "revoke-zap-access") {
      const targetName = formatName(String(body.target_name || ""));
      const targetKey = norm(targetName);
      if (targetKey.length < 3) return reply({error:"Selecione um cadastro ZAP válido."},400);
      const { data: target, error: targetError } = await db.from("pelada_name_access")
        .select("display_name,status,entry_category").eq("normalized_name",targetKey).maybeSingle();
      if (targetError) throw targetError;
      if (!target || target.status !== "approved" || !isZapCategory(target.entry_category))
        return reply({error:"Este nome não possui cadastro ZAP aprovado."},409);
      const { error: revokeError } = await db.from("pelada_name_access").update({
        status:"revoked", decided_at:new Date().toISOString(), decided_by:admin.display_name
      }).eq("normalized_name",targetKey).eq("status","approved");
      if (revokeError) throw revokeError;
      const { data: player, error: playerError } = await db.from("pelada_players")
        .select("id").eq("normalized_name",targetKey).maybeSingle();
      if (playerError) throw playerError;
      if (player) {
        const { error: updatePlayerError } = await db.from("pelada_players")
          .update({entry_category:"Convidado"}).eq("id",player.id);
        if (updatePlayerError) throw updatePlayerError;
        const { data: queued, error: queueError } = await db.from("pelada_queue")
          .select("id").eq("player_id",player.id).maybeSingle();
        if (queueError) throw queueError;
        if (queued) {
          const { error: deleteError } = await db.from("pelada_queue").delete().eq("id",queued.id);
          if (deleteError) throw deleteError;
          const { error: logError } = await db.from("pelada_removal_logs").insert({
            admin_name:admin.display_name, player_name:target.display_name, actor_category:"ADM"
          });
          if (logError) throw logError;
        }
      }
      return reply({ok:true,name:target.display_name,revoked_by:admin.display_name});
    }

    if (action === "export-pdf") {
      const { data: rows, error: rowsError } = await db.from("pelada_queue")
        .select("id,is_goalkeeper,is_guest,arrived_at,player:pelada_players(name)")
        .order("arrived_at", { ascending: true });
      if (rowsError) throw rowsError;
      const ordered = (rows || []).sort((a: any, b: any) => {
        if (Boolean(a.is_guest) !== Boolean(b.is_guest)) return a.is_guest ? 1 : -1;
        return new Date(a.arrived_at || 0).getTime() - new Date(b.arrived_at || 0).getTime();
      });
      return reply({ ok: true, admin: admin.display_name, players: ordered });
    }
    if (action === "check-code") return reply({ valid: true, name: admin.display_name });
    if (action === "list-removable") {
      const { data: rows, error } = await db.from("pelada_queue")
        .select("id,player:pelada_players(name)").order("arrived_at", { ascending: true });
      if (error) throw error;
      const { data: admins, error: adminsError } = await db.from("pelada_adm_credentials")
        .select("name_key").eq("active", true);
      if (adminsError) throw adminsError;
      const removable = rows || [];
      return reply({ players: removable.map((row: any) => ({ id: row.id, name: row.player.name })), admin: admin.display_name });
    }
    if (action === "remove-player") {
      const target = String(body.target_name || "").trim();
      if (target.length < 2) return reply({ error: "Nome do jogador inválido." }, 400);
      const targetKey = norm(target);
      const { data: targetAdmin, error: targetAdminError } = await db.from("pelada_adm_credentials")
        .select("name_key,display_name,active").eq("name_key", targetKey).maybeSingle();
      if (targetAdminError) throw targetAdminError;

      const player = await findPlayerByNameKey(targetKey, db);
      if (!player) return reply({ error: "Jogador não encontrado." }, 404);
      const { data: queued, error: queueError } = await db.from("pelada_queue")
        .select("id").eq("player_id", player.id).maybeSingle();
      if (queueError) throw queueError;
      if (!queued) return reply({ error: "Este jogador não está na lista atual." }, 404);
      const { error: deleteError } = await db.from("pelada_queue").delete().eq("id", queued.id);
      if (deleteError) throw deleteError;
      const { error: logError } = await db.from("pelada_removal_logs").insert({
        admin_name: admin.display_name, player_name: player.name, actor_category: "ADM"
      });
      if (logError) throw logError;
      return reply({ ok: true, admin: admin.display_name, name: player.name });
    }
    if (action === "list-removal-logs") {
      const { data, error } = await db.from("pelada_removal_logs")
        .select("admin_name,player_name,removed_at,actor_category").order("removed_at", { ascending: false }).limit(100);
      if (error) throw error;
      return reply({ logs: data || [] });
    }
    if (action === "adm-entry") {
      const { data: statusData, error: statusError } = await db.rpc("pelada_queue_status");
      if (statusError) throw statusError;
      const status = Array.isArray(statusData) ? statusData[0] : statusData;
      
      const added = await addApprovedName(admin.display_name, goalkeeper, db, "ADM");
      if (!added) return reply({ error: "Este ADM já está na lista." }, 409);
      return reply({ ok: true, name: admin.display_name, is_goalkeeper: goalkeeper });
    }
    return reply({ error: "Ação não reconhecida." }, 400);
  } catch (error) {
    console.error("pelada-adm-entry error:", error);
    const msg = String((error as Error)?.message || "");
    if (msg === "BLOCKED_QUEUE_NAME") return reply({ error: "Este nome está bloqueado para entrada na fila." }, 403);
    if (msg.startsWith("ENTRY_CATEGORY_MISMATCH:")) {
      const category = msg.split(":")[1];
      return reply({ error: "ENTRADA NÃO AUTORIZADA! Este nome já está cadastrado. Sua entrada específica é: " + category + ". Selecione a entrada correta para continuar.", entry_category: category }, 409);
    }
    if (msg.toLowerCase().includes("duplicate")) return reply({ error: "Este nome já está na lista." }, 409);
    if (msg.includes("fechada")) return reply({ error: "A lista está fechada no momento." }, 409);
    return reply({ error: "Não foi possível concluir a operação. Tente novamente." }, 500);
  }
});