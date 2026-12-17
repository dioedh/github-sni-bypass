# check.local.ps1 —— 模块私有判据（骨架升级不覆盖本文件）
# 约定：与 check.ps1 同作用域 dot-source，直接用 $Root / Add-Result。
# 本模块为「纯反代」架构：受管域在 hosts 恒指 127.0.0.1，本地 CA 终结 TLS；
# 真实 v4/v6 只作为 ghrp 上游候选由 -hint/-seed 喂入，不写进 hosts，不做直连优先/兜底回退。

# 1) 限流单入口：lib/ratelimit.sh 必须存在；候选探测侧 lib/hint.sh 调用，env.sh 载入
$rl = Join-Path $Root 'lib/ratelimit.sh'
if (Test-Path -LiteralPath $rl) {
    Add-Result 'OK' 'lib/ratelimit.sh 存在（目标级令牌桶唯一实现）'
} else {
    Add-Result 'FAIL' '缺少 lib/ratelimit.sh：限流没有唯一入口'
}

foreach ($pair in @(
    @{ File = 'lib/hint.sh'; Sym = 'rl_allow' },
    @{ File = 'lib/env.sh'; Sym = 'ratelimit.sh' }
)) {
    $p = Join-Path $Root $pair.File
    if (-not (Test-Path -LiteralPath $p)) {
        Add-Result 'FAIL' ("缺少 {0}" -f $pair.File)
        continue
    }
    $txt = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8)
    if ($txt -match [regex]::Escape($pair.Sym)) {
        Add-Result 'OK' ("{0} 引用 {1}" -f $pair.File, $pair.Sym)
    } else {
        Add-Result 'FAIL' ("{0} 未引用 {1}：限流/载入链断裂" -f $pair.File, $pair.Sym)
    }
}

# 2) 退役旧逻辑零残留：直连选路 / 双路竞速 / 第二通道 / 历史留案池已整条拆除。
#    config 里不得再出现退役键定义；.sh 去注释代码行不得再调用退役函数或读退役变量。
$cfgTxt = [IO.File]::ReadAllText((Join-Path $Root 'config.conf'), [Text.Encoding]::UTF8)
$retiredCfgKeys = @(
    'RS_SKIP', 'GH_FALLBACK', 'GH_AVOID', 'RS_EDGE_FASTLY',
    'RS_V6', 'RS_V6_TO', 'ST_DIRECT_FIRST', 'ST_DIRECT_CACHE', 'ST_DIRECT_MAX',
    'ST_RACE', 'ST_RACE_RATIO', 'ST_RACE_TTL',
    'CIPORT2', 'RS_CH_ARGS', 'RS_CH_DOM', 'RS_ALIAS', 'API_URL'
)
$cfgRetiredHit = @()
foreach ($k in $retiredCfgKeys) {
    if ($cfgTxt -cmatch ('(?m)^' + $k + '\s*=')) { $cfgRetiredHit += $k }
}
if ($cfgRetiredHit.Count -eq 0) {
    Add-Result 'OK' 'config.conf 无直连/竞速/第二通道/别名退役键残留'
} else {
    Add-Result 'FAIL' ('config.conf 仍残留退役键: ' + ($cfgRetiredHit -join ', '))
}

$retiredCodeSym = @(
    'rs_pick', 'rs_pool_file', 'rs_pool_list', 'rs_pool_note', 'rs_wifi_ok',
    'rs_cache_boot', 'rs_domain_run', 'rs_prev_v6', 'rs_v6_seg', 'rs_dns_v6',
    'rs_inuse_ok', 'rs_chan_note', 'rs_chan_rule', 'rs_alias_of',
    'pb_one', 'pb_batch', 'pb_ensure_route', 'pb_drop_route', 'pb_route_keep',
    'pb_ipt_lock', 'pb_ipt_unlock', 'pb_quic_pair_add', 'pb_quic_pair_del',
    'ciadpi2', 'ARGS2', 'CIPORT2'
)
$shScan = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Filter *.sh |
    Where-Object { $_.FullName -notmatch '\\dist\\' })
$codeRetiredHit = @()
foreach ($f in $shScan) {
    foreach ($line in (Get-Content -LiteralPath $f.FullName -Encoding UTF8)) {
        $code = $line -replace '^\s*#.*$', '' -replace '\s+#.*$', ''
        foreach ($sym in $retiredCodeSym) {
            if ($code -match [regex]::Escape($sym)) {
                $codeRetiredHit += ("{0}: {1}" -f $f.Name, $line.Trim())
            }
        }
    }
}
if ($codeRetiredHit.Count -eq 0) {
    Add-Result 'OK' '.sh 代码行无退役函数/变量调用（去注释扫描）'
} else {
    Add-Result 'FAIL' ('.sh 仍调用退役符号: ' + ($codeRetiredHit -join '；'))
}

# 3) gh_ip_ok 唯一实现：只允许 lib/hint.sh 定义；判据为可信前缀族，无写死黑名单
$ghFiles = Get-ChildItem -LiteralPath $Root -Recurse -Include *.sh -ErrorAction SilentlyContinue |
    Where-Object { -not $_.PSIsContainer -and $_.FullName -notmatch '\\dist\\' }
$ghDefs = @()
foreach ($f in $ghFiles) {
    $txt = [IO.File]::ReadAllText($f.FullName, [Text.Encoding]::UTF8)
    if ($txt -match 'gh_ip_ok\s*\(\)') { $ghDefs += ($f.FullName.Substring($Root.Length + 1) -replace '\\', '/') }
}
if ($ghDefs.Count -eq 1 -and $ghDefs[0] -eq 'lib/hint.sh') {
    Add-Result 'OK' 'gh_ip_ok 唯一实现在 lib/hint.sh'
} else {
    Add-Result 'FAIL' ("gh_ip_ok 定义点不唯一或位置错误: " + ($ghDefs -join ', '))
}
$hintTxt = [IO.File]::ReadAllText((Join-Path $Root 'lib/hint.sh'), [Text.Encoding]::UTF8)
if ($hintTxt -match 'GH_TRUST') {
    Add-Result 'OK' 'gh_ip_ok 判据为可信前缀族（无硬黑名单）'
} else {
    Add-Result 'FAIL' 'lib/hint.sh 的 gh_ip_ok 缺可信前缀白名单'
}

# 4) seed 动态派生：hint.sh 必须定义 seed_build / seed_get，service.sh 走 seed_get 注入
foreach ($pair in @(
    @{ File = 'lib/hint.sh'; Sym = 'seed_build' },
    @{ File = 'lib/hint.sh'; Sym = 'seed_get' },
    @{ File = 'lib/ghrp.sh'; Sym = 'seed_get' }
)) {
    $p = Join-Path $Root $pair.File
    if (-not (Test-Path -LiteralPath $p)) {
        Add-Result 'FAIL' ("缺少 {0}" -f $pair.File)
        continue
    }
    $txt = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8)
    if ($txt -match [regex]::Escape($pair.Sym)) {
        Add-Result 'OK' ("{0} 引用 {1}" -f $pair.File, $pair.Sym)
    } else {
        Add-Result 'FAIL' ("{0} 未引用 {1}：seed 动态链断裂" -f $pair.File, $pair.Sym)
    }
}
if ($cfgTxt -match 'GHRP_SEED\s*=') {
    Add-Result 'FAIL' 'config.conf 仍残留写死 GHRP_SEED'
} else {
    Add-Result 'OK' 'config.conf 无写死 GHRP_SEED'
}

# 5) allow 后缀派生 + trust 动态并入：
#    allow 只从 GHRP_DOMAINS 派生（无手抄配置副本）；trust = 固定基线 + meta 段前缀。
if ($cfgTxt -cmatch 'GHRP_ALLOW\s*=') {
    Add-Result 'FAIL' 'config.conf 仍手抄 GHRP_ALLOW 副本，allow 应从域名清单派生'
} else {
    Add-Result 'OK' 'config.conf 无 GHRP_ALLOW 手抄副本'
}
$ghrpLibPath = Join-Path $Root 'lib/ghrp.sh'
if (-not (Test-Path -LiteralPath $ghrpLibPath)) {
    Add-Result 'FAIL' '缺少 lib/ghrp.sh：反代启停没有唯一实现库'
} else {
    $ghrpTxt = [IO.File]::ReadAllText($ghrpLibPath, [Text.Encoding]::UTF8)
    if ($ghrpTxt -cmatch 'ghrp_allow_suffix\(\)' -and $ghrpTxt -match '-allow "\$\(ghrp_allow_suffix\)"' -and $ghrpTxt -cmatch 'ghrp_start\(\)') {
        Add-Result 'OK' 'lib/ghrp.sh 唯一实现 allow 后缀派生与 ghrp 启停'
    } else {
        Add-Result 'FAIL' 'lib/ghrp.sh allow 派生/启停链断裂：缺函数或未注入 -allow'
    }
}
$metaTxt = [IO.File]::ReadAllText((Join-Path $Root 'lib/meta.sh'), [Text.Encoding]::UTF8)
if ($metaTxt -cmatch 'trust_build\(\)' -and $metaTxt -match 'GH_TRUST') {
    Add-Result 'OK' 'lib/meta.sh trust_build 并入 meta 段前缀'
} else {
    Add-Result 'FAIL' 'lib/meta.sh trust 动态并入链断裂'
}
if ($cfgTxt -cmatch 'GH_TRUST\s*="[^"]+"') {
    Add-Result 'OK' 'GH_TRUST 固定基线在位（运行时再并 meta 段）'
} else {
    Add-Result 'FAIL' 'config.conf GH_TRUST 固定基线缺失'
}

# 6) 纯反代落地：resolve.sh 只把受管域指到 127.0.0.1；动态 /32 输入来自 hint-all + seed。
$resTxt = [IO.File]::ReadAllText((Join-Path $Root 'resolve.sh'), [Text.Encoding]::UTF8)
if ($resTxt -cmatch 'rs_ghrp_emit\(\)' -and $resTxt -match '127\.0\.0\.1') {
    Add-Result 'OK' 'resolve.sh 落地为纯反代（受管域指 127.0.0.1）'
} else {
    Add-Result 'FAIL' 'resolve.sh 缺 rs_ghrp_emit 回环落地（纯反代链断裂）'
}
# 落地层不写真实直连地址：代码行不得出现把候选 v4/v6 直接 echo 进 hosts 的旧分支。
$resLandReal = @()
foreach ($line in (Get-Content -LiteralPath (Join-Path $Root 'resolve.sh') -Encoding UTF8)) {
    $code = $line -replace '^\s*#.*$', '' -replace '\s+#.*$', ''
    if ($code -match 'echo\s+"?\$_(rs|pick|pip|ip)') { $resLandReal += $line.Trim() }
}
if ($resLandReal.Count -eq 0) {
    Add-Result 'OK' '落地层无真实 IP 直连回写分支'
} else {
    Add-Result 'FAIL' ('落地层仍回写真实 IP: ' + ($resLandReal -join '；'))
}
$hcTxt = [IO.File]::ReadAllText((Join-Path $Root 'hosts-conf.sh'), [Text.Encoding]::UTF8)
if ($hcTxt -match 'hint-all' -and $hcTxt -match '\bseed\b') {
    Add-Result 'OK' 'dyn_wanted 输入来自 hint-all 与 seed（反代上游候选）'
} else {
    Add-Result 'FAIL' 'hosts-conf.sh dyn_wanted 未接 hint-all/seed 上游候选'
}
$svcTxt = [IO.File]::ReadAllText((Join-Path $Root 'service.sh'), [Text.Encoding]::UTF8)
if ($svcTxt -notmatch 'ciadpi2' -and $svcTxt -notmatch 'ARGS2') {
    Add-Result 'OK' 'service.sh 单实例拉起（无第二通道残留）'
} else {
    Add-Result 'FAIL' 'service.sh 仍带第二通道实例残留'
}

# 7) 域名分组变量必须空格分隔，且与受管清单单一真源对齐
$gKeys = @('DOM_CORE','DOM_ASSET','DOM_STATIC')
$gVal  = @{}
foreach ($gk in $gKeys) {
    $gkPat = '(?m)^' + $gk + '="([^"]*)"'
    if ($cfgTxt -cmatch $gkPat) { $gVal[$gk] = $Matches[1] }
}
$commaBad = @()
foreach ($gk in $gKeys) {
    if ($gVal.ContainsKey($gk) -and $gVal[$gk] -match ',') { $commaBad += $gk }
}
if ($commaBad.Count -eq 0 -and $gVal.Count -eq 3) {
    Add-Result 'OK' '域名分组全部空格分隔（for 循环按域切分）'
} else {
    Add-Result 'FAIL' ('域名分组含逗号，会把多个域粘成一个 token: ' + ($commaBad -join ','))
}
$gAll = @()
foreach ($gk in $gKeys) {
    if ($gVal.ContainsKey($gk)) { $gAll += @($gVal[$gk] -split '\s+' | Where-Object { $_ }) }
}
$gpSet = @()
if ($cfgTxt -cmatch '(?m)^GHRP_DOMAINS="([^"]*)"') { $gpSet = @($Matches[1] -split ',' | Where-Object { $_ }) }
$orphan  = @($gAll | Where-Object { $gpSet -notcontains $_ })
$missing = @($gpSet | Where-Object { $gAll -notcontains $_ })
if ($gAll.Count -gt 0 -and $orphan.Count -eq 0 -and $missing.Count -eq 0) {
    Add-Result 'OK' ("域名分组与受管域名清单对齐（$($gAll.Count) 域）")
} else {
    Add-Result 'FAIL' ("分组与受管清单不一致 多余[$($orphan -join ',')] 缺漏[$($missing -join ',')]")
}

# 8) 探针必须保留 CA 校验：全链路不得出现 -k / --insecure。
$insec = @($shScan | Where-Object { ([IO.File]::ReadAllText($_.FullName, [Text.Encoding]::UTF8)) -cmatch '(?m)(^|\s)(-k|--insecure)(\s|$)' })
if ($insec.Count -eq 0) {
    Add-Result 'OK' '探针全链路保留 CA 证书校验（无 -k / --insecure）'
} else {
    Add-Result 'FAIL' ('关闭了证书校验: ' + (($insec | ForEach-Object { $_.Name }) -join ','))
}

# 9) 上游纯净度两层机制：
#    第一层归属门（lib/purity.sh）：候选进池前按权威段 CIDR 判定；第二层定时对账：
#    哨兵周期调 purity_reconcile 清残留。purity.sh 必须被 env.sh 载入，hint/seed 过归属门。
$pu = Join-Path $Root 'lib/purity.sh'
if (Test-Path -LiteralPath $pu) {
    $puTxt = [IO.File]::ReadAllText($pu, [Text.Encoding]::UTF8)
    $puDefs = @('ip_pure', 'purity_reconcile') | Where-Object { $puTxt -match ($_ + '\(\)') }
    if ($puDefs.Count -eq 2) {
        Add-Result 'OK' 'lib/purity.sh 定义 ip_pure 归属门与 purity_reconcile 对账'
    } else {
        Add-Result 'FAIL' ('lib/purity.sh 缺函数: ' + ($puDefs -join ','))
    }
} else {
    Add-Result 'FAIL' '缺少 lib/purity.sh：纯净度门未落地'
}

foreach ($pair in @(
    @{ File = 'lib/env.sh'; Sym = 'purity.sh' },
    @{ File = 'lib/hint.sh'; Sym = 'ip_pure' },
    @{ File = 'sentinel.sh'; Sym = 'purity_reconcile' }
)) {
    $p = Join-Path $Root $pair.File
    if (-not (Test-Path -LiteralPath $p)) {
        Add-Result 'FAIL' ("缺少 {0}" -f $pair.File)
        continue
    }
    $txt = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8)
    if ($txt -match [regex]::Escape($pair.Sym)) {
        Add-Result 'OK' ("{0} 接入 {1}" -f $pair.File, $pair.Sym)
    } else {
        Add-Result 'FAIL' ("{0} 未接入 {1}：纯净度链断裂" -f $pair.File, $pair.Sym)
    }
}
if ($cfgTxt -cmatch '(?m)^ST_PURITY_EVERY\s*=\s*\d+') {
    Add-Result 'OK' 'config.conf ST_PURITY_EVERY 定时对账周期在役'
} else {
    Add-Result 'FAIL' 'config.conf 缺 ST_PURITY_EVERY 对账周期配置'
}
# 归属门基线必须覆盖粗族整族（20./8），否则第二层精确门比第一层粗门更严，误杀合法后端
if ($puTxt -match '20\.0\.0\.0/8' -and $puTxt -match '_pu_reserved') {
    Add-Result 'OK' '归属门基线对齐粗族且含保留段黑名单'
} else {
    Add-Result 'FAIL' '归属门基线窄于粗族或缺保留段黑名单，会误杀合法上游'
}
# 对账清洗不得把上游池剔空：hint 整域无纯净候选时原样保留行，seed 为空不覆盖
if ($puTxt -match '原样保留' -and $puTxt -match 'rm -f "\$_tmp"') {
    Add-Result 'OK' '对账清洗保留上游池，不剔空 hint/seed'
} else {
    Add-Result 'FAIL' '对账清洗会剔空 hint/seed 上游池'
}

# 10) 候选负缓存 + 公告 /32 补位：
#     负缓存按 IP 记账（查/标/清/回收四件套），service 启动挂回收；fallback 优先取 meta 公告 /32 单地址。
foreach ($pair in @(
    @{ File = 'lib/hint.sh'; Sym = 'neg_is_bad' },
    @{ File = 'lib/hint.sh'; Sym = 'neg_mark' },
    @{ File = 'lib/hint.sh'; Sym = 'neg_clear' },
    @{ File = 'lib/hint.sh'; Sym = 'neg_gc' },
    @{ File = 'service.sh'; Sym = 'neg_gc' }
)) {
    $p = Join-Path $Root $pair.File
    if (-not (Test-Path -LiteralPath $p)) {
        Add-Result 'FAIL' ("缺少 {0}" -f $pair.File); continue
    }
    $txt = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8)
    if ($txt -match [regex]::Escape($pair.Sym)) {
        Add-Result 'OK' ("{0} 接入 {1}" -f $pair.File, $pair.Sym)
    } else {
        Add-Result 'FAIL' ("{0} 未接入 {1}：负缓存链断裂" -f $pair.File, $pair.Sym)
    }
}
if ($cfgTxt -cmatch '(?m)^NEG_TTL\s*=\s*\d+') {
    Add-Result 'OK' 'config.conf NEG_TTL 负缓存周期在役'
} else {
    Add-Result 'FAIL' 'config.conf 缺 NEG_TTL 负缓存周期配置'
}
if ($hintTxt -match '/32') {
    Add-Result 'OK' 'fallback 优先提取 meta 公告 /32 单地址补位'
} else {
    Add-Result 'FAIL' 'fallback 未取公告 /32 地址，仍只猜段首代表位'
}

# 11) 借鉴 FastGithub 的判活链：TCP 预筛 → 完整 TLS 复核；DoH 源冷却；缓存周期跟随
#     记录 TTL；族别配额。准入只认本轮实测：不存在好值免探档与 spare 补位档。
foreach ($pair in @(
    @{ File = 'lib/hint.sh'; Sym = 'tcp_pre' },
    @{ File = 'lib/hint.sh'; Sym = 'doh_src_ok' },
    @{ File = 'lib/hint.sh'; Sym = 'doh_src_bad' },
    @{ File = 'lib/hint.sh'; Sym = 'cache_ttl' },
    @{ File = 'service.sh'; Sym = 'neg_gc' },
    @{ File = 'service.sh'; Sym = 'doh_gc' }
)) {
    $p = Join-Path $Root $pair.File
    if (-not (Test-Path -LiteralPath $p)) {
        Add-Result 'FAIL' ("缺少 {0}" -f $pair.File); continue
    }
    $txt = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8)
    if ($txt -match [regex]::Escape($pair.Sym)) {
        Add-Result 'OK' ("{0} 接入 {1}" -f $pair.File, $pair.Sym)
    } else {
        Add-Result 'FAIL' ("{0} 未接入 {1}：判活链断裂" -f $pair.File, $pair.Sym)
    }
}
# hint_score 两级判据：TCP 预筛 → 完整 TLS 复核（--resolve + 证书自证），本轮实测为准。
# 反向探针：好值免探档 / spare 补位档若回潮，下面这组符号必须一处都不在。
$retired = @('good_get', 'good_set', 'good_clear', 'good_gc', 'GOOD_DIR', 'GOOD_TTL',
    'spare_set', 'spare_get', 'spare_clear', 'spare_gc', 'SPARE_DIR', 'SPARE_TTL', 'HINT_DEPTH_MIN')
$hitRetired = @($retired | Where-Object { $hintTxt -match [regex]::Escape($_) })
if ($hintTxt -match 'tcp_pre "\$2"' -and $hintTxt -match '--resolve' -and $hitRetired.Count -eq 0) {
    Add-Result 'OK' 'hint_score 两级判据（TCP 预筛/完整 TLS）在役，无好值免探与 spare 补位残留'
} else {
    Add-Result 'FAIL' ("hint_score 判据断裂或已退役档回潮：{0}" -f ($hitRetired -join ', '))
}
# 族别配额：选取 awk 必须带 v6 上限与 v4 补位队列
if ($hintTxt -match 'v6max' -and $hintTxt.Contains('q4[++nq4]')) {
    Add-Result 'OK' '候选选取带族别配额（v4 至少一条 / v6 上限）'
} else {
    Add-Result 'FAIL' '候选选取缺族别配额，同族候选仍可占满名额'
}
# 12) v6 纳管门：v6 族只有当内核有 ip6tables nat 表（能 REDIRECT 进 ciadpi 分片）时才进候选。
#     反向探针：只要出现 hint_v6_exit 单独决定 _hb_v6（没有 hint_v6_managed 与它同条件），
#     就等于把「有 v6 出口但管不到」的裸连值放回主池——那正是 raw/release-assets 整域 502 的来路。
#     判据出处：2dust/v2rayNG RootProxyManager.kt "Most stock kernels have no ip6tables nat table"。
if (-not $hintTxt.Contains('hint_v6_managed()')) {
    Add-Result 'FAIL' '缺 hint_v6_managed 判据：v6 未纳管仍会进候选，裸连族无拦'
} elseif ($hintTxt -match 'if\s+hint_v6_exit\s*&&\s+hint_v6_managed') {
    Add-Result 'OK' 'v6 纳管门在役：无 ip6tables nat 表时 v6 不进候选（有出口但管不到则留空给 -seed）'
} elseif ($hintTxt -match 'GHRP_ENABLE' -and $hintTxt -match '_hb_v6\s*=\s*1') {
    # v5.0.3 曾以「纯反代下用户侧不裸连」为由，让 GHRP_ENABLE=1 也放 v6 进候选。
    # 该前提已被 2026-12-17 现场推翻：ghrp 以 uid2000 回源，v4 443 命中 REDIRECT 进 ciadpi，
    # v6 443 无任何规则（内核无 ip6tables nat）——v6 候选就是裸连，竞速赢了也拿不回合格首响应。
    Add-Result 'FAIL' 'v6 纳管门被 GHRP_ENABLE 绕过：ghrp 自身 v6 回源仍是裸连，v6 不许进候选'
} else {
    Add-Result 'FAIL' 'v6 纳管门未接线：_hb_v6 仍只由 hint_v6_exit 判定'
}
# 13) 双枪确认：hint_score 必须对同一候选连打两枪 TLS，两枪都过才写 score。
#     反向探针：只有一次 hint_tls_once 调用（单枪）等于把抖动样本当稳态。
$tlsHits = ([regex]::Matches($hintTxt, 'hint_tls_once\s+"\$1"\s+"\$2"')).Count
if ($tlsHits -ge 2 -and $hintTxt -match 'sleep 2') {
    Add-Result 'OK' ("hint_score 双枪确认在役（hint_tls_once 调用 {0} 次 + 2s 令牌间隔）" -f $tlsHits)
} else {
    Add-Result 'FAIL' ("双枪确认断裂：hint_tls_once 调用 {0} 次（需 2 次）或未守 2s 令牌间隔" -f $tlsHits)
}
# 14) 纯动态候选面（v5.7.0）：地址只能来自官方 meta 的精确地址与实时 DoH 解析，不许有自建表。
#     反向判据：hint.sh 不许再有写死的段/末位/第三方候选池定义，也不许出现 IPv4 字面量；
#     config 里 HINT_V4_LAST_*/HINT_V4_FASTLY_NETS/HINT_V6_EDGE 必须已退役。
$hintNoTmpl = -not ($hintTxt -match 'hint_v4_tmpl|hint_v6_tmpl|hint_src_pool')
$hintIpHit = @($hintTxt -split "`n" | Where-Object { $_ -notmatch '^\s*#' -and $_ -match '\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b' })
$v4cfgLeft = @($cfgTxt -split "`n" | Where-Object { $_ -match '^(HINT_V4_LAST|HINT_V4_FASTLY_NETS|HINT_V6_EDGE)\s*=' })
$authWired = ($hintTxt -match 'hint_auth_pool\s*\(\)') -and ($hintTxt -match 'hint_meta_build\s*\(\)') -and ($hintTxt -match '(?m)^\s*hint_meta_build\s*$') -and (-not ($hintTxt -match 'hint_learn|learn\.v4'))
if ($hintNoTmpl -and $hintIpHit.Count -eq 0 -and $v4cfgLeft.Count -eq 0 -and $authWired) {
    Add-Result 'OK' '候选面纯动态：无写死段/末位/第三方池，无 IPv4 字面量；权威表已接入，无自建学习表'
} else {
    Add-Result 'FAIL' ("候选面仍有静态残留：模板已删={0}，IPv4 字面量行={1}，退役键残留={2}，接线={3}" -f $hintNoTmpl, $hintIpHit.Count, $v4cfgLeft.Count, $authWired)
}
# 15) 证书巡检（v5.6.5）：用户库目录对齐本机 reader 实测枚举口径，巡检入口只有一个，缺项要能补装。
#     口径：SDK35 实测 AndroidCAStore 只枚举 /data/misc/keychain/cacerts-added（Conscrypt 默认
#     用户库根）；writer 必须与 reader 同目录。per-user 镜像目录只允许出现在清理轨（rm），
#     不得作为补写目标。反向探针：service.sh 里再出现 ff_trust() 本地定义 = 两处定义漂移。
$ffPath = Join-Path $Root 'lib/fftrust.sh'
$svPath = Join-Path $Root 'service.sh'
$sePath = Join-Path $Root 'sentinel.sh'
$ffTxt = if (Test-Path -LiteralPath $ffPath) { [IO.File]::ReadAllText($ffPath, [Text.Encoding]::UTF8) } else { '' }
$svTxt = if (Test-Path -LiteralPath $svPath) { [IO.File]::ReadAllText($svPath, [Text.Encoding]::UTF8) } else { '' }
$seTxt = if (Test-Path -LiteralPath $sePath) { [IO.File]::ReadAllText($sePath, [Text.Encoding]::UTF8) } else { '' }
$ffPerUserLines = @($ffTxt -split "`n" | Where-Object { $_ -match '/data/misc/user/\*/cacerts-added' })
$ffPerUserWrite = @($ffPerUserLines | Where-Object { $_ -notmatch '^\s*#' -and $_ -notmatch 'rm -f' })
$ffDirsOk = $ffTxt.Contains('/data/misc/keychain/cacerts-added') -and ($ffPerUserWrite.Count -eq 0)
if ($ffTxt -match 'ff_ca_audit' -and $ffTxt -match 'ff_ca_install' -and $ffTxt -match 'ff_ca_dirs' -and $ffDirsOk) {
    Add-Result 'OK' '证书巡检三件套在 lib/fftrust.sh，writer 对齐 legacy 用户库（reader 实测枚举目录），per-user 仅清理轨'
} else {
    Add-Result 'FAIL' ("证书巡检缺件，或 writer/reader 目录不一致（legacy={0}，per-user 写入行={1}）" -f $ffTxt.Contains('/data/misc/keychain/cacerts-added'), $ffPerUserWrite.Count)
}
if ($svTxt -notmatch 'ff_trust\(\)\s*\{') {
    Add-Result 'OK' 'service.sh 不再本地定义 ff_trust（唯一真源在 lib/fftrust.sh）'
} else {
    Add-Result 'FAIL' 'service.sh 仍有 ff_trust 本地定义，与 lib 双份漂移'
}
if ($seTxt -match 'ff_trust' -and $seTxt -match 'ST_CERT_EVERY' -and $seTxt -match 'CERT_NEXT') {
    Add-Result 'OK' '哨兵按 ST_CERT_EVERY 周期巡检证书（缺项即补装）'
} else {
    Add-Result 'FAIL' '哨兵未挂证书周期巡检，用户库被重建后无法自愈'
}
if ($ffTxt -notmatch 'u:object_r:') {
    Add-Result 'OK' '用户库权限走 chown 跟随目录 + chmod 644 + restorecon/chcon 沿用目录标签（不硬编码 SELinux 标签）'
} else {
    Add-Result 'FAIL' '证书层硬编码了 SELinux 标签，换 ROM/换用户会写错上下文'
}
if ($cfgTxt -cmatch '(?m)^ST_CERT\s*=\s*1' -and $cfgTxt -cmatch '(?m)^ST_CERT_EVERY\s*=\s*\d+') {
    Add-Result 'OK' 'config.conf 证书巡检开关与周期在役（ST_CERT / ST_CERT_EVERY）'
} else {
    Add-Result 'FAIL' 'config.conf 缺 ST_CERT / ST_CERT_EVERY'
}
# 负缓存在役；好值档配置必须已退役（config.conf 不得再出现 GOOD_TTL / HINT_DEPTH_MIN）
$negTtl = if ($cfgTxt -cmatch '(?m)^NEG_TTL\s*=\s*(\d+)') { [int]$Matches[1] } else { $null }
$cfgRetired = @('GOOD_TTL', 'HINT_DEPTH_MIN') | Where-Object { $cfgTxt -cmatch "(?m)^$_`s*=" }
if ($null -ne $negTtl -and $cfgRetired.Count -eq 0) {
    Add-Result 'OK' '负缓存 NEG_TTL 在役，好值/spare 档配置已退役'
} else {
    Add-Result 'FAIL' ("负缓存缺失或退役配置未清：{0}" -f ($cfgRetired -join ', '))
}
foreach ($kv in @('DOH_OK_TTL', 'TTL_MIN', 'TTL_MAX', 'TCP_TO', 'HINT_V6_MAX')) {
    if ($cfgTxt -cmatch ("(?m)^" + $kv + "\s*=\s*\d+")) {
        Add-Result 'OK' ("config.conf {0} 在役" -f $kv)
    } else {
        Add-Result 'FAIL' ("config.conf 缺 {0}" -f $kv)
    }
}
# 缓存周期跟随记录 TTL：必须落 hint.ttl 且 hint_get/seed_get 经 cache_ttl 读它
if ($hintTxt -match 'hint\.ttl' -and $hintTxt -match 'cache_ttl') {
    Add-Result 'OK' '缓存周期跟随解析记录 TTL（hint.ttl + cache_ttl）'
} else {
    Add-Result 'FAIL' '缓存周期仍写死 HINT_CACHE_TTL，未跟随记录 TTL'
}
# 核心域补救轮：解析值全探死时仍要拿公告 /32 再探一次（原逻辑只在列表为空时补位）
if ($hintTxt -match '补救轮') {
    Add-Result 'OK' '核心域解析值全探死时触发 /32 补救轮'
} else {
    Add-Result 'FAIL' '补位只在解析为空时触发，核心域全探死仍会整行缺失'
}

# 12) shell 算术禁止指数 **：mksh/dash 不支持 $(( 2 ** n ))，整段 CIDR/数值匹配会
#     报 "unexpected '*'" 返回失败（实测归属门把全部 v4 误判不纯剔出候选）。awk 的 ^ 幂
#     不在此列，只扫 shell 算术展开 $(( ... ** ... ))。
$arithExp = @()
foreach ($f in $shScan) {
    foreach ($line in (Get-Content -LiteralPath $f.FullName -Encoding UTF8)) {
        $code = $line -replace '^\s*#.*$', '' -replace '\s+#.*$', ''
        if ($code -match '\$\(\([^)]*\*\*') { $arithExp += ("{0}: {1}" -f $f.Name, $line.Trim()) }
    }
}
if ($arithExp.Count -eq 0) {
    Add-Result 'OK' 'shell 算术无 ** 指数（mksh/dash 兼容）'
} else {
    Add-Result 'FAIL' ('shell 算术使用不支持的 ** 指数: ' + ($arithExp -join '；'))
}
# 归属门 v4 匹配用循环累乘求掩码，不走指数
if ($puTxt -match 'while' -and $puTxt -notmatch '\$\(\(\s*2\s*\*\*') {
    Add-Result 'OK' '归属门 v4 掩码以循环累乘计算（无指数）'
} else {
    Add-Result 'FAIL' '归属门 v4 掩码仍用指数计算，低版本 shell 下误杀 v4'
}

# 13) 证书挂载判据必须与火狐官方同一套，且 dex 可重建。
# 火狐 EnterpriseRoots 只收 alias.startsWith("user:") 的条目（见
# src\helper\reference\EnterpriseRoots.java）。模块侧若自写第二套过滤（曾经用
# ^user:[0-9a-f]{8}\.[0-9]+$ 正则），挂载目标与挂载校验就会各说各话：官方口径认、
# 私有口径不认时，验收报"未枚举出 user: alias"而火狐实际能用；反过来更糟——
# 自检绿、火狐仍判 unknown CA。判据只有一处，改口径必须同时改这里。
$helperSrc = Join-Path $Root 'src\helper\CertHelper.java'
if (-not (Test-Path -LiteralPath $helperSrc)) {
    Add-Result 'FAIL' '缺少 src\helper\CertHelper.java：设备侧 dex 无源可重建'
} else {
    $hTxt = [IO.File]::ReadAllText($helperSrc, [Text.Encoding]::UTF8)
    if ($hTxt -match 'AndroidCAStore' -and $hTxt -match 'alias\.startsWith\("user:"\)') {
        Add-Result 'OK' 'CertHelper 取证书走官方 AndroidCAStore + user: 前缀口径'
    } else {
        Add-Result 'FAIL' 'CertHelper 未按官方口径取证书（AndroidCAStore / user: 前缀缺失）'
    }
    if ($hTxt -match '\^user:\[0-9a-f\]') {
        Add-Result 'FAIL' 'CertHelper 仍保留自写 user: 正则过滤：与官方判据两套并存'
    } else {
        Add-Result 'OK' 'CertHelper 无自写 user: 正则（判据唯一）'
    }
}

$dexBuild = Join-Path $Root 'src\helper\build-dex.ps1'
if (Test-Path -LiteralPath $dexBuild) {
    Add-Result 'OK' 'src\helper\build-dex.ps1 存在（dex 可复现重建）'
} else {
    Add-Result 'FAIL' '缺少 src\helper\build-dex.ps1：改了 Java 也无从重建 bin\cert-helper.dex'
}
$dexBin = Join-Path $Root 'bin\cert-helper.dex'
if (-not (Test-Path -LiteralPath $dexBin)) {
    Add-Result 'FAIL' '缺少 bin\cert-helper.dex：装机后无登记入口'
} elseif ((Get-Item -LiteralPath $dexBin).Length -lt 4096) {
    Add-Result 'FAIL' 'bin\cert-helper.dex 体积异常（<4KB，疑似空壳/截断）'
} else {
    Add-Result 'OK' 'bin\cert-helper.dex 存在且体积合理'
}

foreach ($ref in @('EnterpriseRoots.java', 'EnterpriseRoots.cpp')) {
    $p = Join-Path $Root ("src\helper\reference\$ref")
    if (Test-Path -LiteralPath $p) {
        Add-Result 'OK' ("官方源码参考在册: src\helper\reference\{0}" -f $ref)
    } else {
        Add-Result 'FAIL' ("缺少官方源码参考 src\helper\reference\{0}：口径失去可核对来源" -f $ref)
    }
}

# 13b) 系统库文件名契约（本版根因）：post-fs-data.sh 从 `ghrp -init` 的
#      CA_HASH_NAME= 行取系统库文件名。这一行此前从未被 main.go 打印过，脚本在
#      解析处直接 abort，整条系统库 bind 一次都没执行——日志只有一行 ERROR，
#      两个系统库目录空空如也，带校验的 curl 全是 000。三处必须同时成立：
#      源码打印、脚本解析、二进制产物里真有这个键（改了源码没重编会在这红）。
$mainGoPath = Join-Path $Root 'src\ghrp\main.go'
# 消费侧在 lib\cacert.sh（装配唯一实现），不在 post-fs-data.sh 的薄壳里
$pfdPath = Join-Path $Root 'lib\cacert.sh'
$ghrpBin = Join-Path $Root 'bin\ghrp'
$hashKey = 'CA_HASH_NAME'
if (-not (Test-Path -LiteralPath $mainGoPath)) {
    Add-Result 'FAIL' '缺少 src\ghrp\main.go：-init 契约无源可核'
} elseif ([IO.File]::ReadAllText($mainGoPath, [Text.Encoding]::UTF8).Contains($hashKey + '=')) {
    Add-Result 'OK' 'main.go 从 -init 打印 CA_HASH_NAME（生产侧在册）'
} else {
    Add-Result 'FAIL' 'main.go 未打印 CA_HASH_NAME：post-fs-data.sh 解析必然 abort，系统库不会挂'
}
if (-not (Test-Path -LiteralPath $pfdPath)) {
    Add-Result 'FAIL' '缺少 lib\cacert.sh：系统库挂载入口不在'
} elseif ([IO.File]::ReadAllText($pfdPath, [Text.Encoding]::UTF8).Contains('s/^' + $hashKey + '=//p')) {
    Add-Result 'OK' 'lib\cacert.sh 按同一键名解析（消费侧在册）'
} else {
    Add-Result 'FAIL' 'lib\cacert.sh 解析的键名与 main.go 打印的不一致'
}
if (-not (Test-Path -LiteralPath $ghrpBin)) {
    Add-Result 'FAIL' '缺少 bin\ghrp：无产物可核'
} elseif (Select-String -LiteralPath $ghrpBin -Pattern $hashKey -SimpleMatch -Quiet -ErrorAction SilentlyContinue) {
    Add-Result 'OK' 'bin\ghrp 产物内含 CA_HASH_NAME（源码已重编落盘）'
} else {
    Add-Result 'FAIL' 'bin\ghrp 产物里没有 CA_HASH_NAME：改了 main.go 却没重编，装上去照样 abort'
}

# 13c) 系统库装配必须两头可复用（本版根因）：装配实现只许在 lib\cacert.sh 一份，
#      post-fs-data.sh（开机）与 service.sh（运行期/热重启）都调 ca_install_all。
#      只在 post-fs-data 里跑的后果是「装机不重启设备就永远挂不上」，热检查必然 000；
#     而两处各写一份，判据会立刻漂移（张数/PEM/md5/SELinux 四道校验都要跟着改两遍）。
$cacertLib = Join-Path $Root 'lib\cacert.sh'
if (Test-Path -LiteralPath $cacertLib) {
    Add-Result 'OK' 'lib\cacert.sh 存在（系统库装配唯一实现）'
} else {
    Add-Result 'FAIL' '缺少 lib\cacert.sh：系统库装配没有唯一实现'
}
foreach ($ent in @('post-fs-data.sh', 'service.sh')) {
    $p = Join-Path $Root $ent
    if (-not (Test-Path -LiteralPath $p)) {
        Add-Result 'FAIL' ("缺少 {0}" -f $ent)
        continue
    }
    $txt = [IO.File]::ReadAllText($p, [Text.Encoding]::UTF8)
    if ($txt.Contains('ca_install_all')) {
        Add-Result 'OK' ("{0} 调用 ca_install_all（复用装配）" -f $ent)
    } else {
        Add-Result 'FAIL' ("{0} 未调用 ca_install_all：系统库在这个入口挂不上" -f $ent)
    }
}
$pfdTxt2 = Join-Path $Root 'post-fs-data.sh'
if ((Test-Path -LiteralPath $pfdTxt2) -and
    ([IO.File]::ReadAllText($pfdTxt2, [Text.Encoding]::UTF8).Contains('mount --bind'))) {
    Add-Result 'FAIL' 'post-fs-data.sh 仍自带 mount --bind：装配出现两份实现'
} else {
    Add-Result 'OK' 'post-fs-data.sh 只做打点与调用，装配无第二份'
}

# 13d) service.sh 里 ca_install_all 只许调一次，且必须在单实例选主门之前。
#      放在选主门之后的后果实测过：deploy 热启动那次走「主进程在位且服务已就绪」分支直接
#      exit 3，装配段一次没跑到，系统库继续空、带校验 curl 依旧 000。两处重复调用则必然
#      一前一后漂移，故用「只出现一次 + 首次出现位置早于首个 exit 3」两条静态判据锁死。
$svcPath = Join-Path $Root 'service.sh'
if (Test-Path -LiteralPath $svcPath) {
    $svcLines = [IO.File]::ReadAllLines($svcPath, [Text.Encoding]::UTF8)
    $caCalls = @()
    $firstExit3 = -1
    for ($i = 0; $i -lt $svcLines.Count; $i++) {
        if ($svcLines[$i].Contains('ca_install_all') -and -not $svcLines[$i].TrimStart().StartsWith('#')) { $caCalls += $i }
        if ($firstExit3 -lt 0 -and $svcLines[$i] -match 'exit\s+3' -and -not $svcLines[$i].TrimStart().StartsWith('#')) { $firstExit3 = $i }
    }
    if ($caCalls.Count -eq 1) {
        Add-Result 'OK' 'service.sh 只调一次 ca_install_all（无双份装配）'
    } else {
        Add-Result 'FAIL' ("service.sh 里 ca_install_all 出现 {0} 次（应恰好 1 次）" -f $caCalls.Count)
    }
    if ($caCalls.Count -ge 1 -and $firstExit3 -ge 0 -and $caCalls[0] -lt $firstExit3) {
        Add-Result 'OK' ('ca_install_all 在首个 exit 3 之前（行 {0} < {1}），让位退出也会装配' -f ($caCalls[0] + 1), ($firstExit3 + 1))
    } else {
        Add-Result 'FAIL' 'ca_install_all 在选主门之后：让位退出那条路径永远装不上证书'
    }
}

# 14) 候选池口径（v4.8.3 根因）：探活结论按「域 + IP」成立，池必须每域一行且带行尾换行。
#     旧写法把 score 记成「IP 耗时」再按 IP join 回所有域，等于把 uploads 的通过广播给
#     github/codeload/gist，前台全 400；池写成整池一行时 purity 的 while read 丢掉最后一行，
#     会把池清成 0 字节。这两条都必须有机器判据，否则改回去没人发现。
$hintShPath = Join-Path $Root 'lib\hint.sh'
$purityPath = Join-Path $Root 'lib\purity.sh'
if (-not (Test-Path -LiteralPath $hintShPath)) {
    Add-Result 'FAIL' '缺少 lib\hint.sh'
} else {
    $hTxt = [IO.File]::ReadAllText($hintShPath, [Text.Encoding]::UTF8)
    if ($hTxt.Contains('_hb_dir/ips')) {
        Add-Result 'FAIL' 'hint.sh 仍按 IP 去重后跨域复用探活结论（_hb_dir/ips 残留）'
    } else {
        Add-Result 'OK' 'hint.sh 未按 IP 去重复用探活结论（逐域×IP 探活）'
    }
    $scoreRow = "'%s %s %s" + "\n'"
    if ($hTxt.Contains($scoreRow) -and $hTxt.Contains('"$_hb_x" "$_hb_ip"')) {
        Add-Result 'OK' 'hint.sh score 按「域 IP 耗时」三字段落盘'
    } else {
        Add-Result 'FAIL' 'hint.sh score 不是三字段（域+IP 键丢失，判定会跨域广播）'
    }
    if ($hTxt.Contains('t[$1 " " $2]')) {
        Add-Result 'OK' 'hint.sh 候选与分数的 join 键是「域 IP」'
    } else {
        Add-Result 'FAIL' 'hint.sh join 未按「域 IP」，候选可能跨域串用'
    }
    if ($hTxt.Contains('printf ''%s' + "\n" + ''' "$_hb_out"')) {
        Add-Result 'OK' 'hint.sh 池输出每域一行且带行尾换行'
    } else {
        Add-Result 'FAIL' 'hint.sh 池输出无行尾换行（while read 消费方会吞掉最后一行）'
    }
}
if (-not (Test-Path -LiteralPath $purityPath)) {
    Add-Result 'FAIL' '缺少 lib\purity.sh'
} else {
    $pTxt = [IO.File]::ReadAllText($purityPath, [Text.Encoding]::UTF8)
    if ($pTxt -match '读到 0 行' -and $pTxt -match '_in=0') {
        Add-Result 'OK' 'purity 清洗读到 0 行时保留原池（不覆盖成空文件）'
    } else {
        Add-Result 'FAIL' 'purity 清洗缺 0 行拦截：空读会 mv 覆盖，把上游池删空'
    }
}

# 15) 验收连通性必须覆盖全清单（缺陷 A）：
#     旧 verify.sh 只手抄 github.com / raw / gist.github.com 三个代表域探活，其余 8 域
#     不探，资源域 502 时验收照样假绿。连通段必须从 GHRP_DOMAINS 派生并逐条遍历；
#     旧三个代表域的验收名不得残留；必须有「全域连通」汇总项。
$vfPath = Join-Path $Root 'verify.sh'
if (-not (Test-Path -LiteralPath $vfPath)) {
    Add-Result 'FAIL' '缺少 verify.sh'
} else {
    $vTxt = [IO.File]::ReadAllText($vfPath, [Text.Encoding]::UTF8)
    if ($vTxt -match 'GHRP_DOMAINS' -and $vTxt -match 'for _d in') {
        Add-Result 'OK' 'verify.sh 连通性从 GHRP_DOMAINS 派生并逐条遍历（覆盖全清单）'
    } else {
        Add-Result 'FAIL' 'verify.sh 连通性未遍历全清单：域名手抄、资源域漏探会假绿'
    }
    $retiredVerify = @('主站连通', 'raw域', 'gist前台')
    $vRetiredHit = @($retiredVerify | Where-Object { $vTxt.Contains($_) })
    if ($vRetiredHit.Count -eq 0) {
        Add-Result 'OK' 'verify.sh 无旧三代表域验收名残留'
    } else {
        Add-Result 'FAIL' ('verify.sh 仍残留旧验收名: ' + ($vRetiredHit -join '、'))
    }
    if ($vTxt -match '全域连通\|(OK|FAIL)\|') {
        Add-Result 'OK' 'verify.sh 有全域连通汇总验收项'
    } else {
        Add-Result 'FAIL' 'verify.sh 缺全域连通汇总验收项'
    }
}

# 16) 反代上游快照巡检链路（v4.8.4 路线三）：
#     ghrp 上游是启动喂入的内存快照、运行期不重读磁盘；哨兵巡检判陈旧后强制重建池
#     （hint_refresh）并只热重启 ghrp（ghrp_start），不重拉主路径（ciadpi/规则），避免
#     两条自愈路径抢动作。启停唯一实现在 lib/ghrp.sh，service.sh 与哨兵共用。
$ghrpLibPath16 = Join-Path $Root 'lib/ghrp.sh'
$hintPath16 = Join-Path $Root 'lib/hint.sh'
$senPath16 = Join-Path $Root 'sentinel.sh'
$svcPath16 = Join-Path $Root 'service.sh'

if ((Test-Path -LiteralPath $ghrpLibPath16) -and (Test-Path -LiteralPath $svcPath16)) {
    $g16 = [IO.File]::ReadAllText($ghrpLibPath16, [Text.Encoding]::UTF8)
    $s16 = [IO.File]::ReadAllText($svcPath16, [Text.Encoding]::UTF8)
    if ($g16 -cmatch 'ghrp_start\(\)' -and $s16 -match 'ghrp_start') {
        Add-Result 'OK' 'ghrp 启停唯一实现在 lib/ghrp.sh，service.sh 共用调用'
    } else {
        Add-Result 'FAIL' 'ghrp 启停未收口到 lib/ghrp.sh（service/哨兵各抄一份会漂移）'
    }
    if ($s16 -match 'start_ghrp') {
        Add-Result 'FAIL' 'service.sh 仍残留旧 start_ghrp 名'
    } else {
        Add-Result 'OK' 'service.sh 无旧 start_ghrp 残留'
    }
}

if ((Test-Path -LiteralPath $hintPath16) -and (Test-Path -LiteralPath $senPath16)) {
    $h16 = [IO.File]::ReadAllText($hintPath16, [Text.Encoding]::UTF8)
    $se16 = [IO.File]::ReadAllText($senPath16, [Text.Encoding]::UTF8)
    if ($h16 -cmatch 'hint_refresh\(\)') {
        Add-Result 'OK' 'hint.sh 定义 hint_refresh 强制重建入口'
    } else {
        Add-Result 'FAIL' 'hint.sh 缺 hint_refresh：巡检陈旧后无法重建池'
    }
    $guardDefined = $se16 -cmatch 'ghrp_health_guard\(\)'
    $guardCalled = ([regex]::Matches($se16, 'ghrp_health_guard')).Count -ge 2
    if ($guardDefined -and $guardCalled) {
        Add-Result 'OK' 'sentinel.sh 定义并挂载 ghrp_health_guard 巡检'
    } else {
        Add-Result 'FAIL' 'sentinel.sh 缺 ghrp_health_guard 定义或未挂进 tick'
    }
    if ($se16 -match 'hint_refresh' -and $se16 -match 'ghrp_start') {
        Add-Result 'OK' '巡检触发：重建池后热重启 ghrp 喂新快照'
    } else {
        Add-Result 'FAIL' '巡检触发链断裂：未接 hint_refresh/ghrp_start'
    }
    # 巡检函数体不得重拉 service.sh：主路径自愈归 fallback/revive_guard，两处抢动作会互踩
    $guardBody = @()
    $inFn = $false
    foreach ($ln in ($se16 -split "`n")) {
        if ($ln -match '^ghrp_health_guard\(\) \{') { $inFn = $true; continue }
        if ($inFn) {
            if ($ln -match '^\}') { break }
            $guardBody += $ln
        }
    }
    $guardText = $guardBody -join "`n"
    if ($guardText -notmatch 'service\.sh') {
        Add-Result 'OK' '巡检热重启不重拉 service.sh（不与主路径自愈抢动作）'
    } else {
        Add-Result 'FAIL' '巡检路径重拉 service.sh：两条自愈路径会互相抢动作'
    }
}

foreach ($kv in @('ST_GHRP_EVERY','ST_GHRP_FAILS','ST_GHRP_RETRY_EVERY','ST_GHRP_TO')) {
    if ($cfgTxt -cmatch ("(?m)^" + $kv + "\s*=\s*\d+")) {
        Add-Result 'OK' ("config.conf {0} 在役" -f $kv)
    } else {
        Add-Result 'FAIL' ("config.conf 缺 {0} 巡检配置" -f $kv)
    }
}

# 17) 退役档残留反向守卫：好值免探档与 spare 补位档已整档删除，service.sh 启动回收
#     入口与状态目录引用必须一并清掉；任何一处回潮都会让本轮实测准入口径重新失效。
$svcPath17 = Join-Path $Root 'service.sh'
if (Test-Path -LiteralPath $svcPath17) {
    $s17 = [IO.File]::ReadAllText($svcPath17, [Text.Encoding]::UTF8)
    $svcRetired = @('good_gc', 'spare_gc', 'goodcache', 'sparecache') |
        Where-Object { $s17 -match [regex]::Escape($_) }
    if ($svcRetired.Count -eq 0) {
        Add-Result 'OK' 'service.sh 无退役档回收入口与状态目录引用'
    } else {
        Add-Result 'FAIL' ("service.sh 退役档残留：{0}" -f ($svcRetired -join ', '))
    }
}

# 18) bin 二进制权限兜底（v4.9.4）：ghrp/ciadpi 打包判 0755、安装器 set_perm、运行时补权
#     三处缺一不可。根因：打包层可执行位只认 .sh，bin 无扩展名二进制落成 0644；ghrp 又缺
#     service.sh 运行时补权，装机后起不来（rc=1），ciadpi 因有 chmod 兜底幸免。
$bp18 = Join-Path $Root 'build.ps1'
$cp18 = Join-Path $Root 'customize.sh'
$sv18 = Join-Path $Root 'service.sh'
$bp18Txt = ''; $cp18Txt = ''; $sv18Txt = ''
if (Test-Path -LiteralPath $bp18) { $bp18Txt = [IO.File]::ReadAllText($bp18, [Text.Encoding]::UTF8) }
if (Test-Path -LiteralPath $cp18) { $cp18Txt = [IO.File]::ReadAllText($cp18, [Text.Encoding]::UTF8) }
if (Test-Path -LiteralPath $sv18) { $sv18Txt = [IO.File]::ReadAllText($sv18, [Text.Encoding]::UTF8) }
$perm18Build = $bp18Txt -match 'bin/\(ghrp\|ciadpi\)'
$perm18Custom = ($cp18Txt -match 'bin/ghrp' -and $cp18Txt -match '0755' -and $cp18Txt -match 'bin/ciadpi')
$perm18Svc = ($sv18Txt -match 'chmod 755 "\$MODDIR/bin/ghrp"')
if ($perm18Build -and $perm18Custom -and $perm18Svc) {
    Add-Result 'OK' 'bin/ghrp/ciadpi 权限三处在役（打包 0755 + 安装 set_perm + 运行时补权）'
} else {
    Add-Result 'FAIL' ("bin 二进制权限兜底断裂：build={0} custom={1} svc={2}，ghrp 可能落成 0644 起不来" -f $perm18Build, $perm18Custom, $perm18Svc)
}

# 19) 段轮换入探（v4.9.4）：候选按段前缀分桶 round-robin，避免前几段占满 POOL_MAX 配额、
#     后段 151.101 PoP 整组被挤出截断、从不被探针见到。hint_balance 必须定义且被 hint_build 调用。
$balDef = $hintTxt -match 'hint_balance\s*\(\)'
$balCall = ([regex]::Matches($hintTxt, 'hint_balance')).Count -ge 2
if ($balDef -and $balCall) {
    Add-Result 'OK' '候选按段轮换入探（hint_balance 定义并接入 hint_build），151.101 PoP 段不再被顺序截断挤出'
} else {
    Add-Result 'FAIL' ("段轮换断裂：定义={0} 引用次数={1}" -f $balDef, ([regex]::Matches($hintTxt, 'hint_balance')).Count)
}

# 20) 权威源（v5.7.0）：官方 api.github.com/meta 优先、镜像兜底、12h 刷新；
#     候选只认官方精确地址与实时解析，代码里不许再有自建表。
$metaGoTxt = [IO.File]::ReadAllText((Join-Path $Root 'src/ghrp/meta.go'), [Text.Encoding]::UTF8)
$learnGone = -not (Test-Path -LiteralPath (Join-Path $Root 'src/ghrp/learn.go'))
$scanGoTxt = [IO.File]::ReadAllText((Join-Path $Root 'src/ghrp/scanner.go'), [Text.Encoding]::UTF8)
$mainGoTxt = [IO.File]::ReadAllText((Join-Path $Root 'src/ghrp/main.go'), [Text.Encoding]::UTF8)
$offFirst = ($metaGoTxt -match '\[\]src\{\{"官方[^}]*metaOfficialURL\}[^}]*metaMirrorURL')
$ttl12 = ($metaGoTxt -match 'metaRefresh\s*=\s*12\s*\*\s*time\.Hour')
# 只看代码，不看注释：写死族退役说明本身就在注释里，注释不构成实现。
$codeOnly = (@($mainGoTxt -split "`n" | Where-Object { $_ -notmatch '^\s*//' }) -join "`n")
$noFam = -not ($codeOnly -match 'fstNets|fst6Nets|coreNets|azFam|func builtinFor|func expand|func weave')
$goIp = @(($mainGoTxt + "`n" + $metaGoTxt) -split "`n" | Where-Object { $_ -notmatch '^\s*//' -and $_ -notmatch '127\.0\.0\.1|0\.0\.0\.0' -and $_ -match '\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b' })
$learnWired = $learnGone -and (-not ($mainGoTxt -match 'learn')) -and (-not ($metaGoTxt -match 'learnTails|learnFor'))
if ($offFirst -and $ttl12 -and $noFam -and $goIp.Count -eq 0 -and $learnWired) {
    Add-Result 'OK' '权威源官方优先/镜像兜底、12h 刷新；Go 侧无 IP 字面量与写死族；无自建学习表'
} else {
    Add-Result 'FAIL' ("权威源或学习表缺陷：官方优先={0} 12h={1} 无写死族={2} Go-IP字面量={3} 学习表接线={4}" -f $offFirst, $ttl12, $noFam, $goIp.Count, $learnWired)
}

# 21) 死位不占候选槽（v4.9.4）：cand 槽位计数前必须先过 neg_is_bad。否则 60s 内已探死的
#     地址仍排在前面占满 POOL_MAX，未探过的末位（154/215）顺移不进来，探针预算反复砸死位。
$hintLines = $hintTxt -split "`n"
$pnHit = $hintLines | Select-String '_hb_pn=\$\(\(_hb_pn \+ 1\)\)' | Select-Object -First 1
$negBeforeSlot = $false
if ($pnHit) {
    $ln = $pnHit.LineNumber
    $lo = [Math]::Max(0, $ln - 6)
    $slice = ($hintLines[$lo..($ln - 2)]) -join "`n"
    $negBeforeSlot = $slice -match 'neg_is_bad'
}
if ($negBeforeSlot) {
    Add-Result 'OK' '候选槽位计数前先过负缓存：死位不占 POOL_MAX 槽，未探末位能顺移入探'
} else {
    Add-Result 'FAIL' '死位仍占候选槽：neg_is_bad 未在槽位计数前过滤，154/215 被死位挤出截断'
}

# 22) 资源域坏边缘护栏（缺陷 #136/#137）：坏边缘握得上却回 Pages 错误页或挂死，旧口径把 404
#     当业务答案直通，且换源重放只开放给主域，资源域错误页直通前台致页面缺图卡住。判据：
#     ① 出口层识别 Pages 错误页指纹；② 重放不再以 coreHost 为限；③ verify 不误把错误页当正常 404。
$ghrpGo22 = Join-Path $Root 'src\ghrp\main.go'
if (Test-Path -LiteralPath $ghrpGo22) {
    $gTxt22 = [IO.File]::ReadAllText($ghrpGo22, [Text.Encoding]::UTF8)
    if (($gTxt22 -match 'Site not found') -and ($gTxt22 -match 'GitHub Pages')) {
        Add-Result 'OK' 'ghrp 识别 Pages 错误页指纹，资源域坏边缘 404 不再直通'
    } else {
        Add-Result 'FAIL' 'ghrp 缺 Pages 错误页指纹识别，坏边缘 404 会直通前台'
    }
    # 旧重放门以 coreHost 取 chost 作主域白名单；重构后资源域同等待遇，源码不得再留 chost 白名单门。
    if ($gTxt22 -notmatch 'chost') {
        Add-Result 'OK' '换源重放覆盖全部受管域，资源域坏边缘可降级换源'
    } else {
        Add-Result 'FAIL' '重放仍残留主域白名单门（chost）：资源域坏边缘无法换源'
    }
} else {
    Add-Result 'FAIL' '缺少 src\ghrp\main.go'
}
if ($vTxt -match 'Site not found') {
    Add-Result 'OK' 'verify.sh 识别 Pages 错误页为坏边缘，资源域 404 不再假绿'
} else {
    Add-Result 'FAIL' 'verify.sh 未识别 Pages 错误页，资源域坏边缘 404 验收假绿'
}

# 23) 热启动必须真换进程（缺陷 #138）：deploy -Start 报「三进程俱在」，但运行中的 ghrp
#     仍是装机前的旧 pid —— service.sh --stop 的归属判据 lib/proc.sh:svc_pids 只认 cmdline
#     含 service.sh 的脚本实例，看不见 $MODDIR/bin/ghrp 与 ciadpi；停不干净 → _svc_ready 判
#     就绪 → exit 3 让位 → 新二进制一次没跑，装包等于装了个空包。
#     判据：① --stop 段必须停常驻进程（按本模块二进制绝对路径判归属）；② deploy 装完必须
#     拿 /proc/<pid>/exe 与磁盘二进制比内容，不许只数进程个数。
$svcPath23 = Join-Path $Root 'service.sh'
if (Test-Path -LiteralPath $svcPath23) {
    $svcTxt23 = [IO.File]::ReadAllText($svcPath23, [Text.Encoding]::UTF8)
    $stopSeg = [regex]::Match($svcTxt23, '(?s)--stop"\s*\]\s*;?\s*then.*?exit 0')
    if ($stopSeg.Success -and ($stopSeg.Value -match 'bin/ghrp')) {
        Add-Result 'OK' 'service.sh --stop 连带停常驻进程 ghrp/ciadpi，热启动不会让位给旧进程'
    } else {
        Add-Result 'FAIL' 'service.sh --stop 只停脚本实例不停 ghrp/ciadpi：热启动 exit 3 让位，新二进制不生效'
    }
} else {
    Add-Result 'FAIL' '缺少 service.sh'
}
$depPath23 = Join-Path $Root 'tools\deploy.ps1'
if (Test-Path -LiteralPath $depPath23) {
    $depTxt23 = [IO.File]::ReadAllText($depPath23, [Text.Encoding]::UTF8)
    if (($depTxt23 -match "/proc/") -and ($depTxt23 -match 'sha256sum')) {
        Add-Result 'OK' 'deploy 装完比对运行中进程 /proc/<pid>/exe 与磁盘二进制，不止数进程'
    } else {
        Add-Result 'FAIL' 'deploy 只数进程个数，证明不了跑的是刚装的二进制'
    }
} else {
    Add-Result 'FAIL' '缺少 tools\deploy.ps1'
}

# 24) 换边缘重放不许清全局连接池（缺陷 #140，v5.2.1 回归修复）：
#     出站 Transport 原先是进程内共享一份，重放里 CloseIdleConnections 是实例级的，
#     会把这个 Transport 上所有 host 的空闲连接一起关掉。页面并发几十个资源，
#     一条撞坏边缘就把其余域已建好的连接全废掉，每个请求重走 TCP+TLS（经 ciadpi 分片
#     每次数百 ms 起），前台表现就是「加载半天才能点」。
#     判据：① 源码不出现 p.up（共享 Transport 字段）；② 出现 transportFor 按域取；
#     ③ 两处重放清池都作用在本域的 tr 上。
$g24 = [IO.File]::ReadAllText((Join-Path $Root 'src\ghrp\main.go'), [Text.Encoding]::UTF8)
if ($g24 -notmatch 'p\.up\b') {
    Add-Result 'OK' 'ghrp 没有共享 Transport 字段（p.up），出站连接按域分开'
} else {
    Add-Result 'FAIL' 'ghrp 仍有共享 Transport（p.up）：重放清池会连带废掉其它域连接，整页变慢'
}
if ($g24 -match 'func \(p \*proxy\) transportFor' -and $g24 -match 'ups\s+map\[string\]\*http\.Transport') {
    Add-Result 'OK' 'ghrp 按域取 Transport（transportFor + ups 表）'
} else {
    Add-Result 'FAIL' 'ghrp 缺少按域 Transport（transportFor / ups 表），重放无法只作废本域连接'
}
#     v5.4.4 起请求期只保留 1 次换边缘重放（照 FastGithub「DNS 只给一条、不做请求期多次重放」），
#     重放里清池仍然必须作用在本域 tr 上：判据改成「清池 ≥1 处」且「replayOut 内按域取 tr」。
$closeOnTr = ([regex]::Matches($g24, 'tr\.CloseIdleConnections\(\)')).Count
$replayFn = [regex]::Match($g24, 'func \(p \*proxy\) replayOut[\s\S]*?\n}')
if ($closeOnTr -ge 1 -and $replayFn.Success -and $replayFn.Value -match 'transportFor\(host\)') {
    Add-Result 'OK' ("换边缘重放只清本域连接（tr.CloseIdleConnections x{0}，replayOut 内 transportFor(host)）" -f $closeOnTr)
} else {
    Add-Result 'FAIL' ('换边缘重放未作用在本域 tr 上（命中 {0} 处，且需 replayOut 内 transportFor(host)）' -f $closeOnTr)
}

# 25) 坏边缘表必须跨进程生命周期（缺陷 #141，v5.2.2 修复）：
#     失败表原先只在内存里，而本模块启停/哨兵重建会反复重启 ghrp（实测日志 188 次启动），
#     每次重启记忆归零，同一批坏 IP 又被重新选中：实测 20.205.243.168 被降级 16 次、
#     20.247.166.65 10 次，跨了十几次重启。前台表现就是资源域一直转圈、整片加载不出来。
#     判据：① Go 侧有落盘参数与读写函数；② 启动脚本把路径传进去；
#           ③ 卸载与清理会带走这个文件（不留死文件）。
$g25 = [IO.File]::ReadAllText((Join-Path $Root 'src\ghrp\main.go'), [Text.Encoding]::UTF8)
if ($g25 -match 'flag\.String\("edgefail"' -and $g25 -match 'func \(p \*proxy\) loadEdgeFail' -and $g25 -match 'func \(p \*proxy\) saveEdgeFail') {
    Add-Result 'OK' 'ghrp 坏边缘表可跨重启（-edgefail + loadEdgeFail/saveEdgeFail）'
} else {
    Add-Result 'FAIL' 'ghrp 缺少坏边缘落盘（-edgefail / loadEdgeFail / saveEdgeFail），重启后又要重踩同一批坏 IP'
}
$s25 = [IO.File]::ReadAllText((Join-Path $Root 'lib\ghrp.sh'), [Text.Encoding]::UTF8)
if ($s25 -match '-edgefail\s+"?\$_gp_edge' -and $s25 -match '_gp_edge=/data/local/tmp/ghsni\.edgefail') {
    Add-Result 'OK' 'ghrp_start 传入坏边缘表落盘路径（且避开 state.sh 的 ghsni- 迁移通配）'
} else {
    Add-Result 'FAIL' 'ghrp_start 没有传 -edgefail，或路径踩了 state.sh 的 ghsni-* 迁移通配（会被搬走）'
}
$u25 = [IO.File]::ReadAllText((Join-Path $Root 'uninstall.sh'), [Text.Encoding]::UTF8)
$c25 = [IO.File]::ReadAllText((Join-Path $Root 'clean.sh'), [Text.Encoding]::UTF8)
if ($u25 -match 'ghsni\.edgefail' -and $c25 -match 'ghsni\.edgefail') {
    Add-Result 'OK' '卸载与清理都会带走坏边缘表文件（不留死文件）'
} else {
    Add-Result 'FAIL' 'uninstall.sh / clean.sh 没清理 ghsni.edgefail，会在设备上留死文件'
}

# 26) 建连失败的候选只有在「父请求还活着」时才许进坏边缘表（缺陷 #142，v5.2.3 修复）：
#     火狐切页/超时会让请求 ctx 取消，cancel 会连带打断这一波全部候选。实测 21:32 一次取消
#     就把 Fastly 整族 4 条（含反复验证过的活边缘 2606:50c0:8000::154）同时记成坏、黑 10 分钟。
#     落盘之后这种误判还会跨重启存活，比原先的内存表更糟——判据必须守住这层守卫。
$g26 = [IO.File]::ReadAllText((Join-Path $Root 'src\ghrp\main.go'), [Text.Encoding]::UTF8)
if ($g26 -match 'if\s+ctx\.Err\(\)\s*==\s*nil\s*\{[^}]*p\.markEdgeDead\(host,') {
    Add-Result 'OK' '候选失败进坏边缘表前先判 ctx.Err()（客户端取消不算上游的错）'
} else {
    Add-Result 'FAIL' 'markEdgeDead 没有 ctx.Err() 守卫或没带域参数：火狐一取消就会把活边缘整族拉黑，落盘后还会跨重启存活'
}

# 27) 全局拨号并发闸必须在位（缺陷 #143，v5.2.4 修复；容量 v5.2.6 调至 12）：
#     旧版每域 raceN×raceWaves 各自并发、全局无上限，11 域并发浏览时几十条握手同时在飞，
#     把本机端口/连接表/分片通道打满，候选在 3s 窗口内超时被误判坏边缘（活边缘 ::154 整族被黑）。
#     判据：① 有容量 dialMax 的全局令牌通道；② dialMax=12（配合 29 段的单条快速通道，
#     稳态每域只占 1 条令牌，11 域并发需要 12；旧的 5 会把请求全堵在排队上，就绪被拖进 8 秒）；
#     ③ 唯一握手出口 upstreamTLS 里先取令牌、defer 释放。缺任一项判 FAIL。
$g27 = [IO.File]::ReadAllText((Join-Path $Root 'src\ghrp\main.go'), [Text.Encoding]::UTF8)
$ok27sem = $g27 -match 'dialSem\s*=\s*make\(chan\s+struct\{\},\s*dialMax\)'
$ok27max = $g27 -match 'dialMax\s*=\s*12\b'
$ok27gate = $g27.Contains('case dialSem <- struct{}{}:') -and $g27.Contains('<-dialSem')
if ($ok27sem -and $ok27max -and $ok27gate) {
    Add-Result 'OK' '全局拨号闸在位（令牌通道 + 上限 12 + 唯一握手出口取放令牌）'
} else {
    Add-Result 'FAIL' "拨号闸缺项：sem=$ok27sem max=$ok27max gate=$ok27gate；并发仍无上限，会自己挤死自己"
}

# 28) 慢请求分段打点必须在位（诊断 #144，v5.2.5）：
#     前台转圈十几秒，必须能区分卡在「握手/排队、等响应头、传 body」哪一段；没有分段耗时，
#     凭体感调并发/超时会重复 v5.2.1 那种越调越差。判据：① forwardResponse 回写字节数；
#     ② ServeHTTP 里有就绪时刻与慢请求打点；③ 有门槛阈值避免正常流量刷屏。
$g28 = [IO.File]::ReadAllText((Join-Path $Root 'src\ghrp\main.go'), [Text.Encoding]::UTF8)
$ok28body = $g28 -match 'func forwardResponse\(w http.ResponseWriter, resp \*http.Response\) \(int64, error\)'
$ok28log = $g28.Contains('logSlowReq(') -and $g28.Contains('tReady := time.Now()')
$ok28gate = $g28.Contains('slowReq =')
if ($ok28body -and $ok28log -and $ok28gate) {
    Add-Result 'OK' '慢请求分段打点在位（就绪/传体/总耗时/大小 + 门槛）'
} else {
    Add-Result 'FAIL' "慢请求打点缺项：body=$ok28body log=$ok28log gate=$ok28gate；前台慢将无法定位分段"
}

# 29) 已知好 IP 必须走单条快速通道，不许每个新连接都竞速（缺陷 #145，v5.2.6 修复）：
#     现场：raw 就绪=7.957s、总=10.591s，而同一时刻竞速实测只有 400-680ms。根因是
#     dialUpstream 每个新连接都拉 raceN×raceWaves 竞速，浏览器一页几十连接同时要 4 条
#     拨号令牌，全挤在 dialSem 上排队，就绪被排队拖进 8 秒。修法是稳态直接用
#     p.pref[host]（上次握手成功的 IP）单条拨号，失败才回落竞速。
#     判据：① 竞速循环之前有 p.pref 取值的快速通道；② 快速通道用的是 upstreamTLS 单条；
#     ③ 快速通道命中时打固定日志（判据可自证，能从前台日志看到走的是哪条路径）。
$g29 = [IO.File]::ReadAllText((Join-Path $Root 'src\ghrp\main.go'), [Text.Encoding]::UTF8)
$i29fast = $g29.IndexOf('good != "" && !p.edgeDead(host, good)')
$i29race = $g29.IndexOf('for wave := 0; wave < waves; wave++')
$ok29order = ($i29fast -ge 0) -and ($i29race -gt $i29fast)
$ok29call = $g29.Contains('p.upstreamTLS(ctx, good, host, false, 0)')
$ok29log = $g29.Contains('已知好 IP 直取')
$ok29cap = ($g29 -match 'fastMaxMs\s*=\s*1\d{3}') -and $g29.Contains('偏慢') -and $g29.Contains('本次照用、下次重选')
if ($ok29order -and $ok29call -and $ok29log -and $ok29cap) {
    Add-Result 'OK' '已知好 IP 单条快速通道在位（竞速之前直拨 + 偏慢撤偏好让下次重选）'
} else {
    Add-Result 'FAIL' "快速通道缺项：order=$ok29order call=$ok29call log=$ok29log cap=$ok29cap；每个新连接都竞速会把就绪拖进排队，或锁死在劣化边缘"
}

# 30) 承载代理的模块必须处理 IPv6（发布规范 R29；缺陷 #146，v5.2.6 修复）：
#     现场：hosts 只写 127.0.0.1、ghrp 只听 IPv4，火狐的 AAAA 拿到真实 IPv6
#     （2606:50c0::），按 Happy Eyeballs 挑那条裸连 Fastly——绕过反代、绕开坏边缘保护，
#     实测 raw 走 v6 3.84s、ip6tables 里 443 一条规则都没有。修法是 hosts 同时写 ::1，
#     ghrp 双栈监听，反代就绪判据要求 v4/v6 都在听。
#     判据：① Go 侧监听 ::1 并把连接并入同一 accept 通道；② resolve.sh 同时输出 ::1；
#     ③ 反代就绪判据不接受「只有 v4 在听」。
$g30 = [IO.File]::ReadAllText((Join-Path $Root 'src\ghrp\main.go'), [Text.Encoding]::UTF8)
$ok30listen = $g30.Contains('net.Listen("tcp6", net.JoinHostPort("::1", _port))')
$ok30accept = $g30.Contains('go p.acceptLoop(ln6, ch, *pass)')
# SOCKS5 只做 IPv4（ATYP=1），v6 目标发进去必被拒：dialTarget 必须让 v6 直连，
# 否则非 directHost 的资源域里 v6 候选整族白试。
$ok30dial = $g30.Contains('net.ParseIP(ip).To4() == nil')
$r30 = [IO.File]::ReadAllText((Join-Path $Root 'resolve.sh'), [Text.Encoding]::UTF8)
$ok30emit = $r30.Contains('echo "::1 $_d"')
# 就绪判据直接读 /proc/net/tcp 与 tcp6 回环 443（state 0A），不走 netstat 列解析；
# 两条套接字表都必须在位，且不许长回 netstat tcp6 解析那条旧实现。
$ok30live = $r30.Contains('/proc/net/tcp') -and $r30.Contains('/proc/net/tcp6') `
    -and $r30.Contains('00000000000000000000000001000000:01BB') `
    -and -not ($r30 -match 'netstat[^\n]*tcp6')
if ($ok30listen -and $ok30accept -and $ok30dial -and $ok30emit -and $ok30live) {
    Add-Result 'OK' 'IPv6 双栈落地在位（ghrp 监听 ::1 + hosts 写 ::1 + 就绪判据读 /proc 双栈 + v6 不走 SOCKS）'
} else {
    Add-Result 'FAIL' "IPv6 缺项：listen=$ok30listen accept=$ok30accept dial=$ok30dial emit=$ok30emit live=$ok30live；火狐会走 AAAA 裸连 Fastly，或 v6 候选被 SOCKS 全灭"
}

# 31) 选路状态必须是 (域,IP) 二元键、排序只能有一个入口（结构性缺陷 #147，v5.2.8 重构）：
#     现场：主页能开，但仓库目录页/发布页/页面内资源「转圈十几秒」。根因不是某条 IP 坏，
#     是选路状态口径错了——旧版同时存在三张表两种键：
#       p.pref[host]→ip（按域，对）、p.lat[ip]→ms（按 IP，错）、p.fail[ip]→时刻（按 IP，错），
#     后果链条实测：8000::133 对 raw 成功 → lat 记全局 680ms → 排序把它提到最前 →
#     avatars 直取它 → 失败 → 按 IP 全局拉黑 10 分钟 → 连本来可用的 raw 一起拖死，
#     前台就是「同域一会通一会不通、raw 时快时慢、前后台对不上」。落盘只写 ip\t时刻，
#     重启后更分不清是哪个域用坏的。
#     判据：① 只剩一张 edges（键 = host|ip）承载耗时与判死；② 旧的三张全局表被删干净；
#     ③ 落盘带域列；④ 排序只有 rankEdges 一个入口；⑤ 纳管域与候选面同步（18 域 + 133 末位）。
$g31 = [IO.File]::ReadAllText((Join-Path $Root 'src\ghrp\main.go'), [Text.Encoding]::UTF8)
$ok31one = $g31 -match 'edges\s+map\[string\]\*edgeState' -and $g31.Contains('p.edges[edgeKey(host, ip)]')
$ok31gone = -not ($g31 -match 'p\.lat\[|p\.fail\[|latEntry|func\s*\(p\s*\*proxy\)\s*sortHintGroup|func\s*\(p\s*\*proxy\)\s*sortByLat')
$ok31disk = $g31.Contains('host\tip\t')
$ok31rank = $g31.Contains('func (p *proxy) rankEdges(host string, ips []string) []string') -and
    ($g31 -match 'ips = p\.rankEdges\(host, ips\)') -and
    -not ($g31 -match 'func\s*\(p\s*\*proxy\)\s*sort[Bb]')
if ($ok31one -and $ok31gone -and $ok31disk -and $ok31rank) {
    Add-Result 'OK' '选路状态是 (域,IP) 二元键，落盘带域列，排序只有 rankEdges 一个入口（一个域用坏不牵连别的域）'
} else {
    Add-Result 'FAIL' "选路口径仍分裂：one=$ok31one gone=$ok31gone disk=$ok31disk rank=$ok31rank；按 IP 的全局表会让一个域的坏边缘拖死别的域"
}

# 32) 纳管域与候选面必须同步（缺陷 #148，v5.2.8；v5.4.0 起不再写死条数）：
#     现场实测：老 11 域之外，页面内资源（camo / user-images / private-user-images /
#     raw.github.com / render / media / viewscreen）全部解析到 185.199.108-111.x 这种已知死位，
#     camo 000/3.26s、user-images 000/8.00s、raw.github.com 000/3.56s——这就是「目录页、
#     发布页转圈十几秒」的直接来源；纳入反代后走活边缘正常（camo@140.82.113.22 200/0.84s）。
#     反过来只加域不补候选末位更糟：纳管域会从「慢但通」变「全失败」（::153 族对资源域 5s 全超时，
#     真活位在 8002::133 / 8003::133）。所以两件事必须同一条判据守着。
#     v5.4.0 把条数从写死 18 改成「与域名分组并集一致、且不少于 18」，避免每次扩域都要改数字。
$c32 = [IO.File]::ReadAllText((Join-Path $Root 'config.conf'), [Text.Encoding]::UTF8)
$cd32 = @($c32 -split "`n" | Where-Object { $_ -match '^GHRP_DOMAINS=' })
$n32cfg = if ($cd32.Count -gt 0) {
    (@(($cd32[0] -replace '^GHRP_DOMAINS=', '').Split(',') | Where-Object { $_.Trim() -ne '' })).Count
} else { 0 }
$ok32cfg = ($n32cfg -ge 18) -and ($n32cfg -eq $gAll.Count)
$ok32n = $g31 -match 'flag\.String\("domains"' -and $g31.Contains('managedDomains := splitList(*domains)') -and
    -not ($g31 -match 'var managedDomains = \[\]string\{')
# 纯动态（v5.7.0）：候选不再由写死族生成。覆盖性由 metaRoles 保证——每个受管域都有角色，
# 未列出的域必须落到默认 web/git 分支；官方 pages / 资源域 / v6 精确地址各有专门分支。
$g32m = [IO.File]::ReadAllText((Join-Path $Root 'src\ghrp\meta.go'), [Text.Encoding]::UTF8)
$ok32v6 = $g32m.Contains('func metaRoles(host string) []string') -and $g32m.Contains('return []string{"web", "git"}')
$ok32v6b = $g32m.Contains('host == "github.io", host == "githubstatus.com"') -and
    $g32m.Contains('strings.HasSuffix(host, ".githubusercontent.com")')
$ok32assets = $g32m.Contains('wantV6') -and $g32m.Contains('metaCandCap')
# 候选生成只许一条路：candidates() 调 candidatesMeta()；写死 expand/weave 已整段退役。
$ok32origin = (-not ($codeOnly -match 'expand\(|expand6\(|weave\(')) -and $g31.Contains('p.candidatesMeta(host)')
$w32 = [IO.File]::ReadAllText((Join-Path $Root 'lib\warmup.sh'), [Text.Encoding]::UTF8)
# 预热清单必须从 GHRP_DOMAINS 派生，不许再手抄一份（§7：加域只许改一个地方）。
$ok32warm = $w32.Contains('${GHRP_DOMAINS}') -and $w32.Contains("tr ',' ' '") -and
    -not ($w32.Contains('user-images.githubusercontent.com'))
# 启动后预热那一段也必须按逗号切分：GHRP_DOMAINS 是逗号分隔，旧写法 `for _d in $GHRP_DOMAINS`
# 把整串当一个 token，只撞 1 次、必失败。
$g32b = [IO.File]::ReadAllText((Join-Path $Root 'lib\ghrp.sh'), [Text.Encoding]::UTF8)
$ok32pre = $g32b.Contains("for _d in `$(printf '%s' `"`${GHRP_DOMAINS:-}`" | tr ',' ' ')")
if ($ok32cfg -and $ok32n -and $ok32v6 -and $ok32v6b -and $ok32assets -and $ok32origin -and $ok32warm -and $ok32pre) {
    Add-Result 'OK' "纳管域 $n32cfg 个与候选面同步（纯动态：metaRoles 覆盖全部角色且有默认分支、无写死 expand/weave、预热清单从 GHRP_DOMAINS 派生且按逗号切分）"
} else {
    Add-Result 'FAIL' "纳管面缺项：cfg=$n32cfg($ok32cfg) go=$ok32n 角色覆盖=$ok32v6 专属分支=$ok32v6b 动态上限=$ok32assets 无写死族=$ok32origin warm=$ok32warm pre=$ok32pre"
}

# ---- 33. /proc/<pid>/cmdline 只许走有界封装（v5.5.8 根因修复）------------------------
# 现场：一次 service.sh --stop 里一个 tr 以 100% CPU 空转 12 分钟不退出，
# /proc/<pid>/fd/0 指向早已消失的 /proc/17249/cmdline，stat utime=17327 / stime=43012。
# 成因是 `tr '\0' ' ' < /proc/<pid>/cmdline` 这种无保护读：进程在 -r 检查后退出，
# read() 返回 ESRCH，tr 把错误当可重试，无限循环。允许的写法只有：
#   lib/proc.sh 的 proc_args（本脚本内所有归属/命令行判断、service.sh、action.sh 用）
#   clean.sh 的 cargs（该脚本按设计不 source 共享库，内联同一口径的有界读）
# 任何新增的 "tr '\0' ' ' < \"/proc/..." 都会在下一次自检直接判 FAIL。
$probe33 = "tr '\0' ' ' < "
$bad33 = @()
$shFiles33 = Get-ChildItem -Path $Root -Recurse -Filter '*.sh' | Where-Object { $_.FullName -notmatch '\\(dist|build)\\' }
foreach ($f33 in $shFiles33) {
    $ln33 = ([IO.File]::ReadAllText($f33.FullName, [Text.Encoding]::UTF8)) -split "`n"
    $n = 0
    foreach ($l33 in $ln33) {
        $n++
        # 注释行不算：本项自己的说明、以及各文件里"旧写法是 X"的留档注释都含该串。
        if ($l33.TrimStart().StartsWith('#')) { continue }
        if ($l33.Contains($probe33) -and $l33.Contains('/proc/')) { $bad33 += "$($f33.Name):$n $($l33.Trim())" }
    }
}
$lib33 = [IO.File]::ReadAllText((Join-Path $Root 'lib\proc.sh'), [Text.Encoding]::UTF8)
$ok33lib = $lib33.Contains('PROC_ARGS_MAX') -and $lib33.Contains('PROC_ARGS_TO') -and
    $lib33.Contains('proc_args() {') -and $lib33.Contains('proc_alive() {') -and
    $lib33.Contains('proc_comm() {') -and $lib33.Contains('proc_sh_like() {') -and
    $lib33.Contains('PROC_ARGS_TO_BIN=$(command -v timeout') -and
    $lib33.Contains('head -c "$PROC_ARGS_MAX" <&3') -and
    $lib33.Contains('exec 3<"$_pa_f"')
$svc33 = [IO.File]::ReadAllText((Join-Path $Root 'service.sh'), [Text.Encoding]::UTF8)
$ok33svc = $svc33.Contains('proc_args "$_pp"') -and $svc33.Contains('proc_sh_like "$_pp"')
$act33 = [IO.File]::ReadAllText((Join-Path $Root 'action.sh'), [Text.Encoding]::UTF8)
$ok33act = $act33.Contains('proc_args "$p"') -and $act33.Contains('proc_alive "$p"') -and
    $act33.Contains('lib/proc.sh')
$cl33 = [IO.File]::ReadAllText((Join-Path $Root 'clean.sh'), [Text.Encoding]::UTF8)
$ok33cl = $cl33.Contains('CLEAN_ARGS_MAX') -and $cl33.Contains('head -c "$CLEAN_ARGS_MAX"')
$fb33 = [IO.File]::ReadAllText((Join-Path $Root 'fallback.sh'), [Text.Encoding]::UTF8)
$ok33fb = $fb33.Contains('proc_alive "$_lp"')
if ($bad33.Count -eq 0 -and $ok33lib -and $ok33svc -and $ok33act -and $ok33cl -and $ok33fb) {
    Add-Result 'OK' "cmdline 读取已全部走有界封装（proc_args/proc_alive，clean.sh 内联 cargs）：直接 tr < /proc 的写法 0 处"
} else {
    Add-Result 'FAIL' "cmdline 读取仍有直连写法或封装缺失：直连=$($bad33.Count) 处 $($bad33 -join ' | ')；lib=$ok33lib svc=$ok33svc act=$ok33act clean=$ok33cl fb=$ok33fb；这种读法在进程中途退出时会让 tr 空转吃满一个核，必须走 proc_args/proc_alive"
}
# 21) nat 头部块顺序契约（v5.7.3）：
#     实测缺陷：nofrag 用固定下标插一次、catch-all 每次 -I 1 强插链首，二者无顺序收口，
#     稳态变成 uid0 → catch-all → nofrag，185.199/151.101 的直连例外对 uid2000 恒不命中
#     （iptables 计数 +0 包），资源域被拖进分片后 8.4s 超时 → 000 / 502。
#     反向判据锁住四件事：只写 OUTPUT、单点收口、不许固定下标、不许把外模块跳转搬链尾。
$cov21 = [IO.File]::ReadAllText((Join-Path $Root 'lib\cover.sh'), [Text.Encoding]::UTF8)
$prb21 = [IO.File]::ReadAllText((Join-Path $Root 'probe.sh'), [Text.Encoding]::UTF8)
$bad21 = @()
if ($cov21 -match '(?m)^\s*echo\s+AE_OUT\s*$') { $bad21 += 'cover.sh 仍在往 AE_OUT 写副本（ghrp_out_chains 只许返回 OUTPUT）' }
$nf21 = @()
$n21c = 0
foreach ($l21c in ($cov21 -split "`n")) {
    $n21c++
    if ($l21c.TrimStart().StartsWith('#')) { continue }
    if ($l21c.Contains('_nf_pos')) { $nf21 += "cover.sh:$n21c" }
}
if ($nf21.Count -gt 0) { $bad21 += "cover.sh 仍用固定下标插 nofrag（$($nf21 -join ' | ')）" }
if (-not $cov21.Contains('ghsni_head_sync() {')) { $bad21 += 'cover.sh 缺 ghsni_head_sync()' }
if (-not $cov21.Contains('nofrag_ensure() { ghsni_head_sync; }')) { $bad21 += 'nofrag_ensure 未委托给 ghsni_head_sync' }
if (-not $cov21.Contains('"$_hs_ch" "$_hs_a"')) { $bad21 += 'ghsni_head_sync 未按 redir_anchor 锚点插入' }
if (-not $prb21.Contains('$((_own + 1))')) { $bad21 += 'ipt_foreign_demote 未实现「挪到 catch-all 之后」' }
if ($prb21 -match '(?m)^\s*iptables[^\n]*-t nat -A\s+"\$@"') { $bad21 += 'ipt_foreign_demote 仍在把外模块跳转 -A 搬链尾' }
$gap21 = @()
foreach ($g21 in @((Join-Path $Root 'config.conf')) + (Get-ChildItem -Path $Root -Recurse -File -Filter *.sh | ForEach-Object { $_.FullName })) {
    if (-not (Test-Path $g21)) { continue }
    $n21 = 0
    foreach ($l21 in ([IO.File]::ReadAllText($g21, [Text.Encoding]::UTF8) -split "`n")) {
        $n21++
        if ($l21.TrimStart().StartsWith('#')) { continue }
        if ($l21.Contains('ST_DEMOTE_GAP') -and -not $l21.Contains('已删')) { $gap21 += ((Split-Path $g21 -Leaf) + ":$n21") }
    }
}
if ($gap21.Count -gt 0) { $bad21 += "ST_DEMOTE_GAP 退役旋钮仍有引用：$($gap21 -join ' | ')" }
if ($bad21.Count -eq 0) {
    Add-Result 'OK' 'nat 头部块顺序契约成立：只写 OUTPUT、nofrag 与 catch-all 单点收口、外模块跳转只挪位置不搬链尾、ST_DEMOTE_GAP 零引用'
} else {
    Add-Result 'FAIL' ("nat 头部块顺序契约被破坏：" + ($bad21 -join '；') + '；顺序错乱会让 185.199/151.101 直连例外失效，资源域 000/502 复发')
}
# 22) 就绪判据完整性（v5.7.4）：
#     实测缺陷：_svc_ready 用「nat 里任意一条 --to-ports 本端口」判就绪，被 /28 动态规则命中，
#     头部块被清空、哨兵被杀也判就绪 → service.sh 3 秒退出、规则不再补，模块假活。
#     判据：就绪必须同时看哨兵实例与头部块（catch-all / nofrag），缺一项就是判据挂错层。
$svc22 = [IO.File]::ReadAllText((Join-Path $Root 'service.sh'), [Text.Encoding]::UTF8)
$bad22 = @()
if (-not $svc22.Contains('sentinel.sh')) { $bad22 += 'service.sh 就绪判据没有包含哨兵实例' }
if (-not $svc22.Contains('ghsni-nofrag')) { $bad22 += 'service.sh 就绪判据没有包含头部块 nofrag' }
if ($svc22 -match 'grep -c -- "--to-ports \$CIPORT') { $bad22 += 'service.sh 仍用「任意同端口规则」判就绪（会被 /28 动态规则假命中）' }
if ($bad22.Count -eq 0) {
    Add-Result 'OK' '就绪判据完整：按进程 + 头部块（catch-all/nofrag）+ 哨兵实例判，不再被 /28 动态规则假命中'
} else {
    Add-Result 'FAIL' ("就绪判据不完整：" + ($bad22 -join '；') + '；会导致「进程在、规则空」的假活')
}
# 23) 插队判据必须区分动作类型（v5.7.5）：
#     实测缺陷：prio_guard 用「第一条含 --dport 443 的规则」判插队，而 nofrag RETURN 也带 443、
#     且按 v5.7.3 的顺序必须在 catch-all 之上 → 每轮误判"被插队"，catch-all 反复删插。
#     判据：取 443 规则时必须带 -j REDIRECT，RETURN 是放行例外不是接管。
$sn23 = [IO.File]::ReadAllText((Join-Path $Root 'sentinel.sh'), [Text.Encoding]::UTF8)
$bad23 = @()
$n23 = 0
foreach ($l23 in ($sn23 -split "`n")) {
    $n23++
    if ($l23.TrimStart().StartsWith('#')) { continue }
    if ($l23 -match "grep -m1 -- '--dport 443'" -and $l23 -notmatch '-j REDIRECT') { $bad23 += "sentinel.sh:$n23" }
}
if ($bad23.Count -eq 0) {
    Add-Result 'OK' '插队判据区分动作类型：取 443 规则只认 -j REDIRECT，nofrag 的 RETURN 不再被误判成插队'
} else {
    Add-Result 'FAIL' ("插队判据退回裸 443 匹配：$($bad23 -join ' | ')；nofrag 在 catch-all 之上时每轮都会误判并删插 catch-all")
}
# 24) 分层日志落点不许压在主日志文件下（v5.7.5）：
#     实测缺陷：STG_FILE 默认 $STATE_DIR/log/stage.log，而 $STATE_DIR/log 是**文件**，
#     导致 stage 记录四条全丢（can't create ... Not a directory）。落点必须是状态根下的独立文件。
$pr24 = [IO.File]::ReadAllText((Join-Path $Root 'probe.sh'), [Text.Encoding]::UTF8)
$bad24 = $pr24 -match 'STG_FILE=\$\{[^}]*\}/log/stage\.log'
$ok24  = $pr24 -match 'STG_FILE=\$\{GHSNI_STG_FILE:-\$\{STATE_DIR:-/data/adb/ghsni\}/stage\.log\}'
if ($bad24) {
    Add-Result 'FAIL' 'probe.sh 的 STG_FILE 仍指向 $STATE_DIR/log/stage.log；主日志 log 是文件，写入必失败'
} elseif ($ok24) {
    Add-Result 'OK' '分层日志落点独立：STG_FILE = $STATE_DIR/stage.log，不压在主日志文件下'
} else {
    Add-Result 'WARN' 'probe.sh 的 STG_FILE 形态已变，人工确认落点不在主日志文件之下'
}
# 25) find -delete 必须同时丢 stdout（v5.7.5）：
#     设备实测 toybox 的 find 带 -delete 会打印被删路径到 stdout，只写 2>/dev/null 会漏条目名。
$bad25 = @()
foreach ($f25 in (Get-ChildItem -LiteralPath $Root -Recurse -Filter *.sh)) {
    $n25 = 0
    foreach ($l25 in ([IO.File]::ReadAllText($f25.FullName, [Text.Encoding]::UTF8) -split "`n")) {
        $n25++
        if ($l25.TrimStart().StartsWith('#')) { continue }
        if ($l25 -match 'find .*-delete' -and $l25 -notmatch '>/dev/null') { $bad25 += "$($f25.Name):$n25" }
    }
}
if ($bad25.Count -eq 0) { Add-Result 'OK' 'find -delete 全部丢弃 stdout：不再把缓存/账本条目名漏到服务输出' }
else { Add-Result 'FAIL' ("find -delete 未丢 stdout：$($bad25 -join ' | ')；会泄漏条目名") }
# 26) 选主口径必须是顶层实例（v5.7.5）：
#     实测缺陷：脚本内部 `$( )` / `| while` 子壳 argv 与主体同为 `sh …/service.sh`，
#     svc_pids 把它们算成"另一个实例"，SVC_BUSY_MAX 窗口永不关闭，新启动一律让位。
$sc26 = [IO.File]::ReadAllText((Join-Path $Root 'service.sh'), [Text.Encoding]::UTF8)
$pc26 = [IO.File]::ReadAllText((Join-Path $Root 'lib\proc.sh'), [Text.Encoding]::UTF8)
$bad26 = @()
if ($pc26 -notmatch 'svc_tops\(\)') { $bad26 += 'lib/proc.sh 缺 svc_tops' }
if ($sc26 -notmatch '_pids=\$\(svc_tops') { $bad26 += 'service.sh 选主未用 svc_tops' }
if ($sc26 -notmatch '_all=\$\(svc_pids') { $bad26 += 'service.sh 缺 _all=$(svc_pids …) 全树口径' }
if ($sc26 -match '(?m)^\s*_pids=\$\(svc_pids') { $bad26 += 'service.sh 选主仍用 svc_pids（会数进子壳）' }
if ($bad26.Count -eq 0) { Add-Result 'OK' '选主口径正确：选主用顶层实例 svc_tops，停机/接管用全树 svc_pids' }
else { Add-Result 'FAIL' ("选主口径回退：" + ($bad26 -join '；')) }