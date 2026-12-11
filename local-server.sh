#!/usr/bin/env bash
# <SEC_SCRIPT_MARKER_v2.3>
# Local server networking. Sourcing this file performs no system changes.
LS_ETC_ROOT=${LS_ETC_ROOT:-/etc}
LS_SYS_ROOT=${LS_SYS_ROOT:-/sys}
LS_STATE_ROOT=${LS_STATE_ROOT:-/var/lib/linux-server-toolbox/local-server}
LS_SCRIPT_PATH=$(readlink -f -- "${BASH_SOURCE[0]}")

ls_info() { printf '[INFO] %s\n' "$*" >&2; }
ls_error() { printf '[FAIL] %s\n' "$*" >&2; }
ls_exec() {
    local PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    local seconds=45 remaining
    export PATH
    if [ "${LS_COMMAND_DEADLINE:-0}" -gt 0 ]; then
        remaining=$((LS_COMMAND_DEADLINE-SECONDS))
        [ "$remaining" -gt 0 ] || return 124
        [ "$remaining" -ge 45 ] || seconds=$remaining
    fi
    # Network helpers must not keep transaction locks alive after this worker exits.
    timeout --kill-after=5s "${seconds}s" "$@" 8>&- 9>&-
}

# Pure parsers/planners use JSON, never source configuration or backup data.
ls_python() {
    /usr/bin/python3 - "$LS_ETC_ROOT" "$@" <<'PY'
import sys, os, re, json, glob, ipaddress, pathlib, tempfile, stat, time
etc, action, *args = sys.argv[1:]
etc = os.path.abspath(etc)
def die(message):
    raise ValueError(message)
def load(path):
    with open(path) as f: return json.load(f)
def save(path, data):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.local-server-')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(data, f, ensure_ascii=False, indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp, 0o600); os.replace(tmp, path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def safe(path):
    p = pathlib.Path(os.path.abspath(path))
    for part in [p, *p.parents]:
        if part.is_symlink(): die('拒绝符号链接配置路径: ' + str(part))
    if p.exists() and not p.is_file(): die('配置路径不是普通文件: ' + str(p))
def text(path):
    safe(path)
    if os.path.getsize(path) > 1024*1024: die('配置文件超过1MiB，停止自动编辑')
    return pathlib.Path(path).read_text()
def iface_valid(iface):
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', iface) or iface == 'lo': die('无效网卡名称')
def unicast(s):
    a = ipaddress.ip_address(s)
    if a.is_unspecified or a.is_multicast or a.is_loopback or a.is_reserved: die('需要有效单播IP: '+s)
    if a.version==4 and int(a)<16777216: die('不能使用0.0.0.0/8地址')
    if a.version == 6 and a.is_link_local: die('IPv6 link-local DNS需要scope，暂不支持')
    return a
def validate(op, cidr, gw, dns, mode):
    if op not in ('static','dhcp','dns') or mode not in ('keep','auto','manual'): die('无效操作或DNS模式')
    if any(c in dns for c in '\n\r\t'): die('DNS请用空格分隔')
    servers = dns.split()
    if len(servers)>6: die('最多填写6个DNS')
    for s in servers: unicast(s)
    if mode=='manual' and not servers: die('手动DNS不能为空')
    if mode!='manual' and servers: die('非手动模式不能填写DNS')
    if op=='dns' and mode!='manual': die('仅DNS操作需要手动DNS')
    if op=='static':
        if mode=='auto': die('静态IPv4不能从DHCP自动获得DNS')
        if not re.fullmatch(r'[0-9.]+/[0-9]{1,2}',cidr): die('IPv4必须带数字CIDR前缀')
        net = ipaddress.IPv4Interface(cidr)
        unicast(str(net.ip))
        if net.network.prefixlen < 31 and net.ip in (net.network.network_address,net.network.broadcast_address): die('不能使用网络或广播地址')
        if gw:
            g = unicast(gw)
            if g.version!=4 or g not in net.network or g==net.ip: die('网关必须是同子网的另一个IPv4地址')
            if net.network.prefixlen<31 and g in (net.network.network_address,net.network.broadcast_address): die('无效网关地址')
    elif cidr or gw: die('此操作不能更改IP或网关')
def yaml_documents():
    import yaml
    class Unique(yaml.SafeLoader): pass
    def mapping(loader,node,deep=False):
        result={}
        for k,v in node.value:
            key=loader.construct_object(k,deep=deep)
            if key in result: die('Netplan存在重复键，拒绝猜测合并结果')
            result[key]=loader.construct_object(v,deep=deep)
        return result
    Unique.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,mapping)
    docs=[]
    for path in sorted(glob.glob(etc+'/netplan/*.yaml')):
        original=text(path)
        if any(getattr(event,'anchor',None) for event in yaml.parse(original)):
            die('Netplan含YAML锚点或别名，停止自动编辑以免同时改动其他接口')
        data=yaml.load(original,Loader=Unique)
        if not isinstance(data,dict) or not isinstance(data.get('network'),dict): die('无效Netplan配置')
        docs.append((path,original,data))
    return docs
def netplan_target(iface):
    found=[]
    for path,original,data in yaml_documents():
        n=data['network']
        for group in ('bridges','bonds','vlans','wifis','tunnels'):
            if iface in (n.get(group) or {}): die('暂不自动修改桥接/绑定/VLAN/无线/隧道')
        for name,conf in (n.get('ethernets') or {}).items():
            if name==iface:
                if not isinstance(conf,dict): die('无效以太网配置')
                if any(k in conf for k in ('match','set-name','renderer')): die('暂不编辑match/重命名/单接口renderer配置')
                if conf.get('openvswitch') is not None or conf.get('routing-policy'): die('暂不编辑Open vSwitch或策略路由')
                if any(not isinstance(a,str) for a in conf.get('addresses',[])): die('地址含高级映射选项，停止自动编辑')
                if any(any(k in r for k in ('table','from','on-link')) for r in conf.get('routes',[])): die('路由含高级策略选项，停止自动编辑')
                found.append((path,original,data,conf))
            elif isinstance(conf,dict) and conf.get('match'):
                die('存在Netplan match规则，无法唯一判断管理范围')
        for group in ('bridges','bonds'):
            for conf in (n.get(group) or {}).values():
                if iface in conf.get('interfaces',[]): die('接口属于桥接或绑定')
    if len(found)!=1: die('Netplan目标接口必须仅定义在一个文件中')
    # Files outside /etc can override/merge configuration, so refuse that case.
    if etc=='/etc' and (glob.glob('/run/netplan/*.yaml') or glob.glob('/lib/netplan/*.yaml')): die('发现/run或/lib的Netplan配置，需人工处理合并')
    return found[0]
def if_files():
    seen=set(); result=[]
    def walk(path):
        path=os.path.abspath(path)
        if path in seen: return
        if len(seen)>64: die('interfaces包含文件过多')
        seen.add(path)
        if not os.path.exists(path): return
        original=text(path); result.append((path,original))
        for line in original.splitlines():
            words=line.split('#',1)[0].split()
            if not words or words[0] not in ('source','source-directory'): continue
            for pattern in words[1:]:
                if pattern.startswith('/etc/'): pattern=etc+pattern[4:]
                elif not os.path.isabs(pattern): pattern=os.path.join(os.path.dirname(path),pattern)
                if not os.path.abspath(pattern).startswith(etc+'/network/'): die('interfaces包含路径超出network目录')
                if words[0]=='source-directory':
                    paths=[]
                    for d in glob.glob(pattern):
                        paths.extend(p for p in glob.glob(d+'/*') if re.fullmatch(r'[A-Za-z0-9_-]+',os.path.basename(p)))
                else: paths=glob.glob(pattern)
                for p in sorted(paths): walk(p)
    walk(etc+'/network/interfaces'); return result
def if_target(iface):
    found=[]
    for path,original in if_files():
        lines=original.splitlines(keepends=True)
        for i,line in enumerate(lines):
            words=line.split('#',1)[0].split()
            if len(words)>=4 and words[:3]==['iface',iface,'inet']:
                if words[3] not in ('static','dhcp') or len(words)!=4: die('暂不支持此ifupdown方法')
                end=i+1
                while end<len(lines):
                    row=lines[end].split('#',1)[0].split()
                    if row and row[0] in ('iface','auto','allow-auto','allow-hotplug','source','source-directory','mapping'): break
                    if row and (row[0] not in ('address','netmask','gateway','dns-nameservers','dns-search','dns-domain','mtu','metric','broadcast','network') or '\\' in lines[end]): die('接口含自定义钩子或复杂选项，停止自动编辑')
                    end+=1
                found.append((path,original,lines,i,end))
    if len(found)!=1: die('ifupdown目标inet stanza必须唯一')
    return found[0]
def file_entry(path,old,new):
    return dict(path=path,original=old,content=new)
try:
    if action=='validate': validate(*args)
    elif action in ('plan-netplan','plan-ifupdown'):
        iface,op,cidr,gw,dns,mode,out,*extra=args
        iface_valid(iface); validate(op,cidr,gw,dns,mode)
        if action=='plan-netplan':
            import yaml
            path,old,data,conf=netplan_target(iface)
            if op!='dns':
                conf['dhcp4']=op=='dhcp'
                # Only IPv4 is replaced; existing static IPv6 remains.
                keep=[a for a in conf.get('addresses',[]) if isinstance(a,str) and ipaddress.ip_interface(a).version==6]
                conf['addresses']=keep+([str(ipaddress.IPv4Interface(cidr))] if op=='static' else [])
                conf.pop('gateway4',None)
                routes=[]
                for route in conf.get('routes',[]):
                    dest=route.get('to','')
                    via=route.get('via','')
                    if dest in ('default','0.0.0.0/0') and ':' not in via: continue
                    routes.append(route)
                if op=='static' and gw: routes.append({'to':'0.0.0.0/0','via':gw})
                if routes or 'routes' in conf: conf['routes']=routes
            if mode!='keep':
                ns=conf.setdefault('nameservers',{})
                ns['addresses']=dns.split() if mode=='manual' else []
                overrides=conf.setdefault('dhcp4-overrides',{})
                overrides['use-dns']=mode=='auto'
                # networkd requires matching overrides when both DHCP families run.
                if conf.get('dhcp6') is True:
                    conf.setdefault('dhcp6-overrides',{})['use-dns']=mode=='auto'
            new=yaml.safe_dump(data,sort_keys=False,allow_unicode=True)
            plan=dict(backend='netplan',interface=iface,files=[file_entry(path,old,new)])
        else:
            path,old,lines,start,end=if_target(iface)
            if mode=='manual' and (not extra or extra[0]!='ready'): die('ifupdown手动DNS需要已安装的resolvconf/resolved if-up钩子')
            remove=set()
            if op!='dns': remove.update(('address','netmask','gateway','broadcast','network'))
            if mode!='keep': remove.add('dns-nameservers')
            newlines=[lines[start] if op=='dns' else 'iface '+iface+' inet '+('static' if op=='static' else 'dhcp')+'\n']
            for line in lines[start+1:end]:
                words=line.split('#',1)[0].split()
                if not words or words[0] not in remove: newlines.append(line)
            if op=='static':
                newlines.append('    address '+str(ipaddress.IPv4Interface(cidr))+'\n')
                if gw: newlines.append('    gateway '+gw+'\n')
            if mode=='manual': newlines.append('    dns-nameservers '+' '.join(dns.split())+'\n')
            new=''.join(lines[:start]+newlines+lines[end:])
            plan=dict(backend='ifupdown',interface=iface,files=[file_entry(path,old,new)])
        plan.update(operation=op,cidr=cidr,gateway=gw,dns=dns,dns_mode=mode)
        save(out,plan)
    elif action=='owner':
        iface=args[0]; iface_valid(iface); np=False; iff=False
        for _,_,data in yaml_documents() if glob.glob(etc+'/netplan/*.yaml') else []:
            n=data['network']
            if iface in (n.get('ethernets') or {}): np=True
            if any(isinstance(c,dict) and c.get('match') for c in (n.get('ethernets') or {}).values()): die('存在Netplan match规则，管理归属不明确')
        for _,original in if_files():
            if re.search(r'^\s*iface\s+'+re.escape(iface)+r'\s+inet\s+',original,re.M): iff=True
        if np and iff: die('Netplan和ifupdown同时定义此网卡')
        print('netplan' if np else 'ifupdown' if iff else 'none')
    elif action=='plan-nm':
        iface,op,cidr,gw,dns,mode,out,uuid,before_path=args
        iface_valid(iface); validate(op,cidr,gw,dns,mode)
        before=load(before_path); after=dict(before)
        if op!='dns':
            after.update({'ipv4.method':'manual' if op=='static' else 'auto','ipv4.addresses':cidr if op=='static' else '', 'ipv4.gateway':gw if op=='static' else ''})
        if mode!='keep':
            for version in (4,6):
                after.update({'ipv%d.dns'%version:','.join(s for s in dns.split() if ipaddress.ip_address(s).version==version) if mode=='manual' else '',
                              'ipv%d.ignore-auto-dns'%version:'yes' if mode=='manual' else 'no'})
        save(out,dict(backend='networkmanager',interface=iface,files=[],nm=dict(uuid=uuid,before=before,after=after),operation=op,cidr=cidr,gateway=gw,dns=dns,dns_mode=mode))
    elif action=='nm-json':
        out=args[0]; values=args[1:]
        keys=['ipv4.method','ipv4.addresses','ipv4.gateway','ipv4.dns','ipv4.ignore-auto-dns','ipv6.dns','ipv6.ignore-auto-dns']
        if len(values)!=len(keys): die('NM快照字段不完整')
        save(out,dict(zip(keys,values)))
    elif action=='get':
        data=load(args[0])
        for key in args[1].split('.'): data=data[key]
        print(data if not isinstance(data,(dict,list)) else json.dumps(data,ensure_ascii=False))
    elif action=='nm-args':
        data=load(args[0])['nm'][args[1]]
        allowed={'ipv4.method','ipv4.addresses','ipv4.gateway','ipv4.dns','ipv4.ignore-auto-dns','ipv6.dns','ipv6.ignore-auto-dns'}
        if set(data)!=allowed: die('备份的NM字段不正确')
        for k,v in data.items():
            if '\n' in v or '\r' in v: die('无效NM字段')
            print(k); print(v)
    elif action=='snapshot':
        plan_path,txn=args; plan=load(plan_path)
        iface_valid(plan['interface'])
        if plan['backend'] not in ('netplan','ifupdown','networkmanager'): die('未知backend')
        for f in plan.get('files',[]):
            p=os.path.abspath(f['path'])
            prefix=etc+('/netplan/' if plan['backend']=='netplan' else '/network/')
            if not p.startswith(prefix): die('配置路径超出管理范围')
            old=text(p)
            if old!=f['original']: die('预览后配置已改变，请重新生成方案')
            s=os.stat(p); f.update(mode=stat.S_IMODE(s.st_mode),uid=s.st_uid,gid=s.st_gid)
        plan.update(status='pending',created=int(time.time()),unit=os.path.basename(txn))
        save(txn+'/state.json',plan)
    elif action=='write':
        state,which=args; data=load(state)
        for f in data.get('files',[]):
            path=f['path']; safe(path)
            fd,tmp=tempfile.mkstemp(dir=os.path.dirname(path),prefix='.local-server-')
            try:
                with os.fdopen(fd,'w') as out: out.write(f[which]); out.flush(); os.fsync(out.fileno())
                os.chmod(tmp,f['mode'])
                if os.geteuid()==0: os.chown(tmp,f['uid'],f['gid'])
                os.replace(tmp,path)
            finally:
                if os.path.exists(tmp): os.unlink(tmp)
    elif action=='status':
        path,value=args; data=load(path); data['status']=value; save(path,data)
    elif action=='restore-plan':
        state,out=args; data=load(state)
        for f in data.get('files',[]):
            f['content']=f['original']; f['original']=text(f['path'])
        if data.get('nm'):
            data['nm']['after']=data['nm']['before']
        for key in ('status','created','unit'): data.pop(key,None)
        # A historical restore is validated by its manager; old IP expectations
        # describe the configuration being replaced, not the restored backup.
        data.update(operation='restore',cidr='',gateway='',dns='',dns_mode='keep')
        save(out,data)
    elif action=='preview':
        import difflib
        data=load(args[0]); print('管理器: '+data['backend']+'  网卡: '+data['interface'])
        for f in data.get('files',[]):
            print(''.join(difflib.unified_diff(f['original'].splitlines(True),f['content'].splitlines(True),fromfile=f['path']+' (当前)',tofile=f['path']+' (计划)')))
        if data.get('nm'): print(json.dumps(data['nm'],ensure_ascii=False,indent=2))
    elif action=='verify-address':
        state,addresses,routes=args; p=load(state); op=p.get('operation')
        if op not in ('static','dhcp'): sys.exit(0)
        ips=[a for link in load(addresses) for a in link.get('addr_info',[]) if a.get('family')=='inet' and a.get('scope')=='global']
        if op=='static':
            desired=ipaddress.IPv4Interface(p['cidr'])
            if not any(a.get('local')==str(desired.ip) and a.get('prefixlen')==desired.network.prefixlen for a in ips): die('新IPv4地址未在接口上生效')
            defaults=[r for r in load(routes) if r.get('dst')=='default']
            if p.get('gateway'):
                if not any(r.get('gateway')==p['gateway'] for r in defaults): die('新默认网关未生效')
            elif defaults: die('此接口仍存在IPv4默认路由')
        elif not ips: die('未获得DHCP IPv4租约')
    elif action=='verify-dns':
        state,actual=args; p=load(state); wanted={str(ipaddress.ip_address(s)) for s in p.get('dns','').split()}
        found=set()
        for word in pathlib.Path(actual).read_text().split():
            try: found.add(str(ipaddress.ip_address(word)))
            except ValueError: pass
        if not wanted.issubset(found): die('DNS运行值未包含全部所选地址，恢复原配置')
    else: die('未知内部操作')
except Exception as e:
    print('[FAIL] '+str(e),file=sys.stderr); sys.exit(1)
PY
}

ls_validate_input() { ls_python validate "$@"; }
ls_plan_netplan() { ls_python plan-netplan "$@"; }
ls_ifupdown_dns_ready() {
    local hook
    for hook in 000resolvconf resolved; do
        [ -x "$LS_ETC_ROOT/network/if-up.d/$hook" ] || continue
        if [ "$hook" = 000resolvconf ]; then command -v resolvconf >/dev/null 2>&1 && return 0
        else ls_exec systemctl is-active --quiet systemd-resolved && return 0; fi
    done
    return 1
}
ls_plan_ifupdown() {
    local ready=missing
    ls_ifupdown_dns_ready && ready=ready
    ls_python plan-ifupdown "$@" "$ready"
}
ls_nm_uuid() {
    local uuid
    uuid=$(ls_exec nmcli -g GENERAL.CON-UUID device show "$1") || return 1
    [[ "$uuid" =~ ^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$ ]] || return 1
    printf '%s\n' "$uuid"
}
ls_plan_nm() {
    local iface=$1 op=$2 cidr=$3 gateway=$4 dns=$5 mode=$6 out=$7 uuid tmp field value
    local -a values=()
    ls_validate_input "$op" "$cidr" "$gateway" "$dns" "$mode" || return 1
    uuid=$(ls_nm_uuid "$iface") || return 1
    for field in ipv4.method ipv4.addresses ipv4.gateway ipv4.dns ipv4.ignore-auto-dns ipv6.dns ipv6.ignore-auto-dns; do
        value=$(ls_exec nmcli --escape no -g "$field" connection show uuid "$uuid") || return 1
        [ "$value" != -- ] || value=''
        [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || return 1
        values+=("$value")
    done
    case "${values[0]}" in auto|manual) ;; *) ls_error '仅支持普通auto/manual IPv4连接。'; return 1;; esac
    tmp=$(mktemp) || return 1
    if ls_python nm-json "$tmp" "${values[@]}" &&
       ls_python plan-nm "$iface" "$op" "$cidr" "$gateway" "$dns" "$mode" "$out" "$uuid" "$tmp"; then rm -f -- "$tmp"; return 0; fi
    rm -f -- "$tmp"; return 1
}

ls_interface_safe() {
    local iface=$1 details
    [[ "$iface" =~ ^[a-zA-Z0-9_.-]{1,15}$ && "$iface" != lo ]] || return 1
    [ -d "$LS_SYS_ROOT/class/net/$iface" ] || return 1
    [ ! -d "$LS_SYS_ROOT/class/net/$iface/wireless" ] || return 1
    [ ! -e "$LS_SYS_ROOT/class/net/$iface/master" ] || return 1
    [ "$(cat "$LS_SYS_ROOT/class/net/$iface/type" 2>/dev/null)" = 1 ] || return 1
    details=$(ls_exec ip -d -j link show dev "$iface") || return 1
    /usr/bin/python3 -c 'import sys,json; x=json.load(sys.stdin); sys.exit(0 if len(x)==1 and not x[0].get("linkinfo",{}).get("info_kind") and not x[0].get("master") else 1)' <<< "$details"
}
ls_detect_manager() {
    local iface=$1 owner uuid nm=0 network_file='' network_status
    ls_interface_safe "$iface" || { ls_error '仅支持独立以太网卡，桥接/绑定/VLAN/无线接口需人工管理。'; return 1; }
    owner=$(ls_python owner "$iface") || return 1
    if ls_exec systemctl is-active --quiet NetworkManager 2>/dev/null; then
        uuid=$(ls_nm_uuid "$iface" 2>/dev/null) && nm=1
    fi
    if ls_exec systemctl is-active --quiet systemd-networkd 2>/dev/null; then
        network_status=$(ls_exec env LC_ALL=C networkctl status --no-pager --full "$iface" 2>/dev/null) || {
            ls_error 'networkd正在运行，但无法查询目标接口归属。'; return 1;
        }
        network_file=$(awk '/Network File:/ {sub(/^.*Network File:[[:space:]]*/,""); print; exit}' <<< "$network_status")
        case "$network_file" in ''|n/a|-)
            if ! grep -q '(unmanaged)' <<< "$network_status"; then
                ls_error 'networkd接口状态不明确，停止自动配置。'; return 1
            fi
            network_file='' ;;
        esac
        if [ -n "$network_file" ]; then
            if [ "$owner" != netplan ] || [ "$nm" = 1 ] || [[ "$network_file" != /run/systemd/network/*netplan*.network ]]; then
                ls_error '原生networkd或多个管理器正在管理此接口，停止修改。'; return 1
            fi
        fi
    fi
    case "$owner" in
        netplan)
            command -v netplan >/dev/null 2>&1 || { ls_error '缺少netplan命令。'; return 1; }
            if [ "$nm" = 1 ]; then
                local name; name=$(ls_exec nmcli -g connection.id connection show uuid "$uuid") || return 1
                [[ "$name" == netplan-* ]] || { ls_error '此接口同时存在非Netplan的活动NM连接。'; return 1; }
            fi
            printf 'netplan\n' ;;
        ifupdown)
            [ "$nm" = 0 ] || { ls_error 'ifupdown和NetworkManager同时管理此接口。'; return 1; }
            command -v ifup >/dev/null 2>&1 && command -v ifdown >/dev/null 2>&1 || return 1
            printf 'ifupdown\n' ;;
        none)
            [ "$nm" = 1 ] || { ls_error '未找到唯一支持的管理器；原生networkd/自定义网络仅提供诊断。'; return 1; }
            printf 'networkmanager\n' ;;
    esac
}

# Every existing ancestor must be root-owned and not writable by other users.
ls_path_secure() {
    local p=$1 kind=${2:-file} mode
    [[ "$p" == /* && "$p" != *$'\n'* ]] || return 1
    while [ "$p" != / ]; do
        [ ! -L "$p" ] || return 1
        if [ -e "$p" ]; then
            [ "$(stat -c %u -- "$p")" = 0 ] || return 1
            mode=$(stat -c %a -- "$p") || return 1
            (( (8#$mode & 0022) == 0 )) || return 1
        fi
        p=$(dirname -- "$p")
    done
    if [ "$kind" = file ]; then [ -f "$1" ]; else [ ! -e "$1" ] || [ -d "$1" ]; fi
}
ls_require_write() {
    [ "$(id -u)" = 0 ] || { ls_error '修改网络需要root。'; return 1; }
    [ "$LS_ETC_ROOT" = /etc ] && [ "$LS_SYS_ROOT" = /sys ] || { ls_error '写入模式只允许当前主机的/etc和/sys。'; return 1; }
    local dependency
    for dependency in timeout flock systemd-run systemctl ip /usr/bin/python3; do
        command -v "$dependency" >/dev/null 2>&1 || { ls_error "缺少命令: $dependency"; return 1; }
    done
    ls_exec systemctl show --property=Version --value >/dev/null || { ls_error '需要运行中的systemd以提供独立回滚。'; return 1; }
    if command -v systemd-detect-virt >/dev/null 2>&1 && systemd-detect-virt --container --quiet; then
        ls_error '容器内不修改共享网络。'; return 1
    fi
    if [ -e "$LS_ETC_ROOT/cloud/cloud.cfg" ] || [ -d "$LS_ETC_ROOT/cloud/cloud.cfg.d" ]; then
        ls_error '发现cloud-init配置，需先由管理员确认并解除网络托管；本工具不接管。'; return 1
    fi
    ls_path_secure "$LS_STATE_ROOT" directory || { ls_error '备份路径所有权/权限不安全。'; return 1; }
}
ls_valid_transaction() {
    local dir=$1
    [[ "$dir" == "$LS_STATE_ROOT"/ls-net-* && "${dir#"$LS_STATE_ROOT"/}" != */* ]] || return 1
    ls_path_secure "$dir" directory && ls_path_secure "$dir/state.json" && ls_path_secure "$dir/engine.sh" &&
        [ ! -L "$dir/lock" ] && [ -f "$dir/lock" ]
}
ls_reload_plan() {
    local state=$1 which=${2:-after} backend iface uuid
    backend=$(ls_python get "$state" backend) || return 1
    iface=$(ls_python get "$state" interface) || return 1
    case "$backend" in
        netplan) ls_exec netplan generate && ls_exec netplan apply ;;
        ifupdown)
            ls_exec ifdown --force "$iface" >&2 || true
            ls_exec ifup --force "$iface" ;;
        networkmanager)
            local -a properties=()
            local data
            uuid=$(ls_python get "$state" nm.uuid) || return 1
            data=$(ls_python nm-args "$state" "$which") || return 1
            mapfile -t properties <<< "$data"
            # Command substitution strips the final empty value; restore it.
            (( ${#properties[@]} % 2 == 0 )) || properties+=('')
            ls_exec nmcli --wait 30 connection modify uuid "$uuid" "${properties[@]}" &&
                ls_exec nmcli --wait 30 connection up uuid "$uuid" ifname "$iface" ;;
        *) return 1 ;;
    esac
}
ls_dns_ready() {
    local backend=$1 target
    [ "$backend" != ifupdown ] || { ls_ifupdown_dns_ready; return; }
    target=$(readlink -f -- "$LS_ETC_ROOT/resolv.conf" 2>/dev/null)
    case "$target" in
        /run/systemd/resolve/stub-resolv.conf|/run/systemd/resolve/resolv.conf)
            ls_exec systemctl is-active --quiet systemd-resolved && command -v resolvectl >/dev/null 2>&1; return ;;
        /run/NetworkManager/resolv.conf)
            ls_exec systemctl is-active --quiet NetworkManager; return ;;
    esac
    if [ -f "$LS_ETC_ROOT/resolv.conf" ] && grep -q '^# Generated by NetworkManager' "$LS_ETC_ROOT/resolv.conf"; then
        ls_exec systemctl is-active --quiet NetworkManager; return
    fi
    ls_error '不能确认系统解析器由所选网络管理器托管；不会覆盖resolv.conf或报告DNS已生效。'
    return 1
}
ls_nm_unchanged() {
    local state=$1 uuid iface data current i
    local -a values=()
    [ "$(ls_python get "$state" backend)" = networkmanager ] || return 0
    iface=$(ls_python get "$state" interface) || return 1
    uuid=$(ls_python get "$state" nm.uuid) || return 1
    [ "$(ls_nm_uuid "$iface")" = "$uuid" ] || { ls_error '活动NM连接已改变，请重新预览。'; return 1; }
    data=$(ls_python nm-args "$state" before) || return 1
    mapfile -t values <<< "$data"
    (( ${#values[@]} % 2 == 0 )) || values+=('')
    for ((i=0;i<${#values[@]};i+=2)); do
        current=$(ls_exec nmcli --escape no -g "${values[i]}" connection show uuid "$uuid") || return 1
        [ "$current" != -- ] || current=''
        [ "$current" = "${values[i+1]}" ] || { ls_error '预览后NM配置被其他程序修改，请重试。'; return 1; }
    done
}
ls_plan_context_ready() {
    local plan=$1 iface expected actual
    iface=$(ls_python get "$plan" interface) || return 1
    expected=$(ls_python get "$plan" backend) || return 1
    actual=$(ls_detect_manager "$iface") || return 1
    [ "$actual" = "$expected" ] || {
        ls_error '网卡管理器已改变，请重新检查当前配置。'; return 1
    }
}
ls_verify_plan() {
    local state=$1 iface backend mode op temp target result=0 attempt ready=0
    iface=$(ls_python get "$state" interface) || return 1
    backend=$(ls_python get "$state" backend) || return 1
    mode=$(ls_python get "$state" dns_mode) || return 1
    op=$(ls_python get "$state" operation) || return 1
    temp=$(mktemp -d) || return 1
    if [ "$op" = static ] || [ "$op" = dhcp ]; then
        for attempt in {1..8}; do
            ls_exec ip -4 -j address show dev "$iface" >"$temp/addresses" &&
                ls_exec ip -4 -j route show default dev "$iface" >"$temp/routes" || break
            if ls_python verify-address "$state" "$temp/addresses" "$temp/routes" 2>"$temp/verify-error"; then ready=1; break; fi
            sleep 1
        done
        if [ "$ready" = 0 ]; then cat "$temp/verify-error" 2>/dev/null >&2; result=1; fi
    fi
    if [ "$mode" = manual ] && [ "$result" = 0 ]; then
        target=$(readlink -f -- "$LS_ETC_ROOT/resolv.conf" 2>/dev/null)
        case "$target" in
            /run/systemd/resolve/stub-resolv.conf|/run/systemd/resolve/resolv.conf)
                ls_exec resolvectl dns "$iface" >"$temp/dns" || result=1 ;;
            *)
                if [ "$backend" = networkmanager ] || [ "$target" = /run/NetworkManager/resolv.conf ] ||
                   grep -q '^# Generated by NetworkManager' "$LS_ETC_ROOT/resolv.conf" 2>/dev/null; then
                    ls_exec nmcli --escape no -g IP4.DNS,IP6.DNS device show "$iface" >"$temp/dns" || result=1
                else cat -- "$LS_ETC_ROOT/resolv.conf" >"$temp/dns" || result=1; fi ;;
        esac
        if [ "$result" = 0 ]; then ls_python verify-dns "$state" "$temp/dns" || result=1; fi
    fi
    rm -rf -- "$temp"
    return "$result"
}
ls_cancel_timer() { ls_exec systemctl stop "$(basename -- "$1").timer" >/dev/null 2>&1 || true; }
ls_rollback_transaction() (
    local dir=$1 status
    ls_valid_transaction "$dir" || { ls_error '备份路径或权限无效。'; return 1; }
    exec 9>"$dir/lock"; flock -x 9 || return 1
    status=$(ls_python get "$dir/state.json" status) || return 1
    case "$status" in pending|rollback-failed) ;; *) return 0;; esac
    if ls_python write "$dir/state.json" original && ls_reload_plan "$dir/state.json" before >>"$dir/apply.log" 2>&1; then
        ls_python status "$dir/state.json" rolled-back || return 1
        ls_cancel_timer "$dir"
        ls_info "已恢复网络备份: $dir"
    else
        ls_python status "$dir/state.json" rollback-failed
        ls_error "自动恢复未完成，请通过本地控制台查看 $dir/apply.log 并重新运行恢复。"
        return 1
    fi
)
ls_keep_transaction() (
    local dir=$1
    ls_valid_transaction "$dir" || return 1
    exec 9>"$dir/lock"; flock -x 9 || return 1
    [ "$(ls_python get "$dir/state.json" status)" = pending ] || { ls_error '此事务已回滚或已结束，不能再保留。'; return 1; }
    ls_python status "$dir/state.json" committed || return 1
    ls_cancel_timer "$dir"
    ls_info "已保留新配置，备份: $dir"
)
ls_start_transaction() (
    local plan=$1 dir pending path LS_COMMAND_DEADLINE=0
    ls_require_write || return 1
    umask 077
    mkdir -p -- "$LS_STATE_ROOT" || return 1
    [ ! -L "$LS_STATE_ROOT/.lock" ] || return 1
    exec 8>"$LS_STATE_ROOT/.lock"; flock -n 8 || { ls_error '已有网络操作正在执行。'; return 1; }
    for pending in "$LS_STATE_ROOT"/ls-net-*/state.json; do
        [ -f "$pending" ] || continue
        case "$(ls_python get "$pending" status)" in pending|rollback-failed) ls_error "存在未结束的事务: $(dirname -- "$pending")"; return 1;; esac
    done
    ls_plan_context_ready "$plan" || return 1
    # Refuse unsafe original files before constructing a root recovery worker.
    while IFS= read -r path; do
        [ -z "$path" ] || ls_path_secure "$path" || return 1
    done < <(/usr/bin/python3 -c 'import json,sys; [print(x["path"]) for x in json.load(open(sys.argv[1])).get("files",[])]' "$plan")
    dir=$(mktemp -d "$LS_STATE_ROOT/ls-net-XXXXXXXX") || return 1
    cp -- "$LS_SCRIPT_PATH" "$dir/engine.sh" && chmod 700 "$dir/engine.sh" || return 1
    : >"$dir/lock"
    exec 9>"$dir/lock"; flock -x 9 || return 1
    ls_python snapshot "$plan" "$dir" || return 1
    if ! ls_nm_unchanged "$dir/state.json"; then
        ls_python status "$dir/state.json" not-applied; return 1
    fi
    if [ "$(ls_python get "$dir/state.json" dns_mode)" = manual ] &&
       ! ls_dns_ready "$(ls_python get "$dir/state.json" backend)"; then
        ls_python status "$dir/state.json" not-applied; return 1
    fi
    # This timer is owned by systemd and survives loss of this terminal/SSH.
    if ! ls_exec systemd-run --quiet --unit="$(basename -- "$dir")" --on-active=180s --timer-property=AccuracySec=1s \
        --property=Type=oneshot /bin/bash "$dir/engine.sh" --internal-rollback "$dir" ||
       ! ls_exec systemctl is-active --quiet "$(basename -- "$dir").timer"; then
        ls_python status "$dir/state.json" not-applied
        ls_cancel_timer "$dir"
        ls_error '无法启动独立回滚计时器，未更改配置。'; return 1
    fi
    # Serialize apply against a timer that fires while a slow command is running.
    [ "$(ls_python get "$dir/state.json" status)" = pending ] || { ls_error '事务已结束，停止应用。'; return 1; }
    LS_COMMAND_DEADLINE=$((SECONDS+120))
    if ! ls_python write "$dir/state.json" content || ! ls_reload_plan "$dir/state.json" after >>"$dir/apply.log" 2>&1 ||
       ! ls_verify_plan "$dir/state.json" >>"$dir/apply.log" 2>&1; then
        flock -u 9
        LS_COMMAND_DEADLINE=0
        ls_error "配置应用失败，正在恢复；日志: $dir/apply.log"
        ls_rollback_transaction "$dir" || true
        return 1
    fi
    flock -u 9
    printf '%s\n' "$dir"
)
ls_apply_plan() {
    local plan=$1 answer dir
    ls_python preview "$plan" || return 1
    ls_info '网络会暂时重载；请保留本地控制台。180秒未确认将恢复，Netplan可能重载所有接口。'
    read -rp '输入 APPLY 应用（其他输入取消）: ' answer || return 1
    [ "$answer" = APPLY ] || return 0
    dir=$(ls_start_transaction "$plan") || return 1
    ls_info "新配置已尝试应用。请从新地址测试连接。也可在新终端执行: sudo bash $dir/engine.sh --keep $dir"
    read -rt 60 -p '确认连接可用后输入 KEEP 保留（60秒内，其他输入立即恢复）: ' answer || answer=''
    printf '\n' >&2
    if [ "$answer" = KEEP ]; then ls_keep_transaction "$dir"
    elif [ "$(ls_python get "$dir/state.json" status)" = committed ]; then ls_info '已在其他终端确认保留。'
    else ls_rollback_transaction "$dir"; return 1; fi
}

ls_status() {
    printf '\n=== 本地网络状态 ===\n'
    ls_exec ip -br address
    ls_exec ip -4 route
    ls_exec ip -6 route
    printf '\nDNS（仅查看，不改写resolv.conf）:\n'
    if command -v resolvectl >/dev/null 2>&1; then ls_exec resolvectl status || true; fi
    [ ! -r "$LS_ETC_ROOT/resolv.conf" ] || cat -- "$LS_ETC_ROOT/resolv.conf"
    printf '\n网卡管理服务:\n'
    ls_exec systemctl is-active NetworkManager systemd-networkd networking 2>/dev/null || true
}
ls_diagnose() {
    local gateway domain
    ls_status
    printf '\n=== 网络分层诊断 ===\n'
    gateway=$(ls_exec ip -4 route show default | awk '/via/ {print $3;exit}')
    if [ -n "$gateway" ] && command -v ping >/dev/null 2>&1; then
        if ls_exec ping -n -c 2 -W 2 "$gateway"; then ls_info '网关ICMP正常。'; else ls_info '网关未响应ICMP；也可能是禁Ping。'; fi
    else ls_info '无IPv4默认网关或缺少ping；内网隔离服务器可无默认路由。'; fi
    read -rp '测试解析的域名（留空跳过，支持内网域名）: ' domain || domain=''
    if [ -n "$domain" ]; then
        if [[ "$domain" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$ ]]; then ls_exec getent ahosts "$domain" || ls_error '解析失败，请检查内网DNS/域名。'
        else ls_error '域名格式无效。'; fi
    fi
    printf '\n邻居/ARP状态:\n'; ls_exec ip neigh show
    printf '\n监听端口:\n'; if command -v ss >/dev/null 2>&1; then ls_exec ss -lntu; fi
}
ls_report() {
    local dir file
    ls_path_secure "$LS_STATE_ROOT" directory || return 1
    (umask 077; mkdir -p -- "$LS_STATE_ROOT/reports") || return 1
    ls_path_secure "$LS_STATE_ROOT/reports" directory || return 1
    file=$(mktemp "$LS_STATE_ROOT/reports/network-XXXXXXXX.txt") || return 1
    { date -Is; ls_status; printf '\n邻居状态:\n'; ls_exec ip neigh; printf '\n监听端口:\n'; ls_exec ss -lntu; } >"$file" 2>&1
    chmod 600 -- "$file"; ls_info "报告已保存（含内网地址）: $file"
}
ls_select_interface() {
    local iface recommended
    ls_exec ip -br link >&2
    recommended=$(ls_exec ip -4 route show default | awk '{for(i=1;i<=NF;i++)if($i=="dev"){print $(i+1);exit}}')
    read -rp "网卡名称（默认 ${recommended:-无}）: " iface || return 1
    iface=${iface:-$recommended}
    ls_interface_safe "$iface" || { ls_error '网卡不受支持或名称无效。'; return 1; }
    printf '%s\n' "$iface"
}
ls_configure() {
    local op=$1 iface backend cidr='' gw='' dns='' mode=manual choice plan
    ls_require_write || return 1
    iface=$(ls_select_interface) || return 1
    backend=$(ls_detect_manager "$iface") || return 1
    if [ "$op" = static ]; then
        read -rp 'IPv4/CIDR（如192.168.1.20/24）: ' cidr || return 1
        read -rp '网关（留空表示不配置此接口的IPv4默认路由）: ' gw || return 1
    fi
    if [ "$op" != dns ]; then
        read -rp 'DNS模式：1手动 2保留现有 3自动（仅DHCP） [1]: ' choice || return 1
        case "${choice:-1}" in 1) mode=manual;;2) mode=keep;;3) mode=auto;;*) return 1;;esac
    fi
    if [ "$mode" = manual ]; then read -rp 'DNS地址（支持内网DNS/IPv6，用空格分隔）: ' dns || return 1; fi
    ls_validate_input "$op" "$cidr" "$gw" "$dns" "$mode" || return 1
    plan=$(mktemp) || return 1
    local result=1
    case "$backend" in
        netplan) ls_plan_netplan "$iface" "$op" "$cidr" "$gw" "$dns" "$mode" "$plan" ;;
        ifupdown) ls_plan_ifupdown "$iface" "$op" "$cidr" "$gw" "$dns" "$mode" "$plan" ;;
        networkmanager) ls_plan_nm "$iface" "$op" "$cidr" "$gw" "$dns" "$mode" "$plan" ;;
    esac && { ls_apply_plan "$plan"; result=$?; }
    rm -f -- "$plan"
    return "$result"
}
ls_backups() {
    local state status choice plan selected i=0
    local -a dirs=()
    ls_require_write || return 1
    for state in "$LS_STATE_ROOT"/ls-net-*/state.json; do
        [ -f "$state" ] || continue
        status=$(ls_python get "$state" status) || continue
        dirs+=("$(dirname -- "$state")"); i=$((i+1))
        printf '[%s] %s (%s)\n' "$i" "${dirs[-1]}" "$status"
    done
    [ "$i" -gt 0 ] || { ls_info '暂无备份。'; return 0; }
    read -rp '选择编号（留空返回）: ' choice || return 0
    [[ "$choice" =~ ^[1-9][0-9]{0,3}$ ]] && ((choice<=i)) || return 0
    selected=${dirs[choice-1]}
    ls_valid_transaction "$selected" || return 1
    status=$(ls_python get "$selected/state.json" status) || return 1
    if [ "$status" = pending ] || [ "$status" = rollback-failed ]; then
        read -rp '输入 KEEP 保留待确认配置；输入 RESTORE 恢复原配置: ' choice || return 0
        case "$choice" in KEEP) ls_keep_transaction "$selected";; RESTORE) ls_rollback_transaction "$selected";; esac
        return
    fi
    plan=$(mktemp) || return 1
    if ls_python restore-plan "$selected/state.json" "$plan"; then
        # Re-read current NM values so a failed restoration restores today's profile.
        if [ "$(ls_python get "$plan" backend)" = networkmanager ]; then
            ls_error 'NM历史配置请查看备份并重新配置；不自动覆盖后来修改的连接。'
        else ls_apply_plan "$plan"; fi
    fi
    rm -f -- "$plan"
}
local_server_main() {
    export LC_ALL=C
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    local choice
    while true; do
        printf '\n=== 本地服务器管理 ===\n'
        echo ' [1] 网络/IP/DNS状态'
        echo ' [2] 配置静态IPv4、网关和DNS'
        echo ' [3] 恢复DHCP自动获取IPv4'
        echo ' [4] 仅修改DNS（支持内网解析服务器）'
        echo ' [5] 网关、域名解析、邻居与监听端口诊断'
        echo ' [6] 保存私有网络诊断报告'
        echo ' [7] 查看备份 / 恢复 / 确认待保留配置'
        echo ' [q] 返回'
        read -rp '请选择: ' choice || return 0
        case "$choice" in
            1) ls_status;;2) ls_configure static;;3) ls_configure dhcp;;4) ls_configure dns;;
            5) ls_diagnose;;6) [ "$(id -u)" = 0 ] && ls_report || ls_error '保存报告需要root。';;
            7) ls_backups;;q|Q) return 0;;*) ls_error '无效选择。';;
        esac
    done
}
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    case "${1:-}" in
        --internal-rollback|--keep)
            [ "$(id -u)" = 0 ] || exit 1
            # The private worker must recover the same state root after SSH loss.
            LS_STATE_ROOT=$(dirname -- "${2:-/invalid}")
            if [ "$1" = --keep ]; then ls_keep_transaction "${2:-}"; else ls_rollback_transaction "${2:-}"; fi ;;
        '') local_server_main;;
        *) ls_error '用法: bash local-server.sh'; exit 1;;
    esac
fi
