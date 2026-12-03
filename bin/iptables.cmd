@rem iptables(COMMAND [CHAIN] [rulenum] [MATCH...] [-j TARGET]): N in env:ERRORLEVEL
@rem   filterTableOverWindowsFirewall(command, chain, ruleSpecification)
:iptables
@set ".argp.code=2"
@for %%V in (cmd nc p s d sp dp mp j tb ic n ln want) do @set ".ipt.%%V="
@goto .argp.parse

@rem arg: commands
:arg[-A][--append]
@set ".ipt.nc=A"&@goto ipt.cmd
:arg[-I][--insert]
@set ".ipt.nc=I"&@goto ipt.cmd
:arg[-D][--delete]
@set ".ipt.nc=D"&@goto ipt.cmd
:arg[-C][--check]
@set ".ipt.nc=C"&@goto ipt.cmd
:arg[-L][--list]
@set ".ipt.nc=L"&@goto ipt.cmd
:arg[-S][--list-rules]
@set ".ipt.nc=S"&@goto ipt.cmd
:arg[-F][--flush]
@set ".ipt.nc=F"&@goto ipt.cmd
:arg[-P][--policy]
@set ".ipt.nc=P"&@goto ipt.cmd
:arg[-Z][--zero]
@set ".ipt.nc=Z"&@goto ipt.cmd
  :ipt.cmd
  @if defined .ipt.cmd (@set ".argp.err=Cannot use -%.ipt.nc% with -%.ipt.cmd%"&@goto .argp.fail)
@set ".ipt.cmd=%.ipt.nc%"&@goto .argp.next

@rem arg: chains Windows Firewall cannot have
:arg[-N][--new-chain][-X][--delete-chain][-E][--rename-chain][-R][--replace]
@set ".argp.err=option '%.argp.o%' is not supported: Windows Firewall has only the built-in INPUT and OUTPUT chains"&@set ".argp.code=1"&@goto .argp.fail

@rem arg: options with a value
:arg[-p][--protocol]
@set ".ipt.want=p"&@goto ipt.take
:arg[-s][--source][--src]
@set ".ipt.want=s"&@goto ipt.take
:arg[-d][--destination][--dst]
@set ".ipt.want=d"&@goto ipt.take
:arg[--sport][--source-port][--sports][--source-ports]
@set ".ipt.want=sp"&@goto ipt.take
:arg[--dport][--destination-port][--dports][--destination-ports]
@set ".ipt.want=dp"&@goto ipt.take
:arg[-j][--jump]
@set ".ipt.want=j"&@goto ipt.take
:arg[-t][--table]
@set ".ipt.want=tb"&@goto ipt.take
:arg[-m][--match]
@set ".ipt.want=m"&@goto ipt.take
:arg[--icmp-type]
@set ".ipt.want=ic"&@goto ipt.take
:arg[--state][--ctstate][--comment]
@set ".ipt.want=ign"&@goto ipt.take
:arg[-i][--in-interface][-o][--out-interface]
@set ".ipt.want=if"&@goto ipt.take
  :ipt.take
@set ".argp.ret=ipt.took"&@goto .argp.take
  :ipt.took
  @if defined .argp.end (@goto .argp.need)
@set ".ipt.t="
  @if defined .argp.w (@set ".ipt.t=%.argp.w:{q}=%")
  @if "%.ipt.want%" == "ign" (@goto .argp.next)
  @if "%.ipt.want%" == "if" (@set ".argp.err=option '%.argp.o%' is not supported: Windows Firewall rules are not bound to an interface name"&@goto .argp.fail)
  @if "%.ipt.want%" == "m" (@goto ipt.match)
@set ".ipt.%.ipt.want%=%.ipt.t%"
  @if "%.ipt.want%" == "sp" @if NOT "%.argp.o:~-1%" == "t" (@set ".ipt.mp=1")
  @if "%.ipt.want%" == "dp" @if NOT "%.argp.o:~-1%" == "t" (@set ".ipt.mp=1")
  @if "%.ipt.want%" == "sp" (@goto ipt.list)
  @if "%.ipt.want%" == "dp" (@goto ipt.list)
@goto .argp.next
  :ipt.list
@set ".argp.ret=ipt.list.got"&@goto .argp.peek
  :ipt.list.got
  @if defined .argp.end (@goto .argp.next)
@set ".ipt.v=%.argp.w%"&@call :ipt.kind
  @if NOT "%.ipt.k%" == "num" (@goto .argp.next)
@set ".argp.ret=ipt.list.took"&@goto .argp.take
  :ipt.list.took
@call set ".ipt.%.ipt.want%=%%.ipt.%.ipt.want%%%,%.argp.w%"
@goto ipt.list
  :ipt.match
@for %%M in (tcp udp icmp state conntrack comment) do @if "%%M" == "%.ipt.t%" @goto .argp.next
  @if "%.ipt.t%" == "multiport" (@set ".ipt.mp=1"&@goto .argp.next)
@set ".argp.err=Couldn't load match `%.ipt.t%':No such file or directory"&@goto .argp.fail

@rem arg: flags
:arg[-n][--numeric]
@set ".ipt.n=1"&@goto .argp.next
:arg[--line-numbers]
@set ".ipt.ln=1"&@goto .argp.next
:arg[-v][--verbose][-x][--exact][-w][--wait]
@goto .argp.next

@rem arg: -h --help
:arg[-h][--help]
@echo iptables v1.8 (banix): the filter table over Windows Firewall
@echo(
@echo Usage: %~n0 -[ACD] chain rule-specification [options]
@echo        %~n0 -I chain [rulenum] rule-specification [options]
@echo        %~n0 -D chain rulenum [options]
@echo        %~n0 -[LSFZ] [chain] [options]
@echo        %~n0 -P chain target [options]
@echo        %~n0 -h (print this help information)
@echo(
@echo Commands:
@echo   --append  -A chain            Append to chain
@echo   --check   -C chain            Check for the existence of a rule
@echo   --delete  -D chain            Delete matching rule from chain
@echo   --delete  -D chain rulenum    Delete rule rulenum (1 = first) from chain
@echo   --insert  -I chain [rulenum]  Insert in chain (Windows Firewall has no order)
@echo   --list    -L [chain]          List the rules in a chain or all chains
@echo   --list-rules -S [chain]       Print the rules in a chain or all chains
@echo   --flush   -F [chain]          Delete all rules in chain or all chains
@echo   --zero    -Z [chain]          Zero counters (nothing to do on Windows)
@echo   --policy  -P chain target     Change policy on chain to target
@echo(
@echo Options:
@echo   --protocol    -p proto        tcp, udp, icmp, all or a number
@echo   --source      -s address[/mask]
@echo   --destination -d address[/mask]
@echo   --sport, --dport port[:port]  with -p tcp or -p udp
@echo   --sports, --dports port[,port...]  (-m multiport)
@echo   --icmp-type type              with -p icmp
@echo   --jump        -j target       ACCEPT, DROP or REJECT
@echo   --table       -t table        only filter exists
@echo   --numeric     -n              numeric output of addresses
@echo   --line-numbers                print line numbers when listing
@echo(
@echo Chains: INPUT is inbound, OUTPUT is outbound; FORWARD only reports its policy.
@echo Rules are Windows Firewall rules named "iptables -A ...", so other rules stay
@echo untouched and invisible here. Changes need an elevated prompt;
@echo BANIX_DRYRUN=1 prints the netsh commands instead of running them.
@for %%V in (cmd nc p s d sp dp mp j tb ic n ln want) do @set ".ipt.%%V="
@goto .argp.stop

@rem main(): N in env:ERRORLEVEL
@rem   runChosenCommand()
:main
@set ".ipt.rc=0"&@set ".ipt.ch=%argv[1]%"&@set ".ipt.a2=%argv[2]%"
@for /l %%I in (1,1,%argc%) do @call :ipt.bang %%I
  @if defined .ipt.err (@goto main.fail)
  @if NOT defined .ipt.cmd (@set ".ipt.err=no command specified"&@goto main.fail)
  @if defined .ipt.tb @if NOT "%.ipt.tb%" == "filter" (@set ".ipt.err=can't initialize iptables table `%.ipt.tb%': Table does not exist (do you need to insmod?)"&@set ".ipt.rc=3"&@goto main.fail)
@call :ipt.args
  @if defined .ipt.err (@goto main.fail)
@"%WinDir%\System32\netsh.exe" advfirewall show currentprofile >NUL 2>NUL
  @if errorlevel 1 (@set ".ipt.err=Windows Firewall with Advanced Security is not available (Vista or later is required)"&@set ".ipt.rc=3"&@goto main.fail)
@call :ipt.do.%.ipt.cmd%
  @if defined .ipt.err (@goto main.fail)
@goto main.end
  :main.fail
  @if "%.ipt.rc%" == "0" (@set ".ipt.rc=2")
@for /f "delims=" %%E in ("%.ipt.err%") do @echo(%~n0 v1.8 (banix): %%E>&2
  @if "%.ipt.rc%" == "2" (@echo(Try `%~n0 -h' or '%~n0 --help' for more information.>&2)
  :main.end
@call :ipt.clean&@set "ERRORLEVEL=%.ipt.rc%"&@goto .std.err.out

@rem ipt.bang(index): S in env:.ipt.err
@rem   rejectNegation(argumentIndex)
:ipt.bang
@call set ".ipt.t=%%argv[%~1]%%"
  @if "%.ipt.t%" == "!" (@set ".ipt.err=negation (!) is not supported by Windows Firewall")
@goto :eof

@rem ipt.args(): S in env:.ipt.err .ipt.num
@rem   checkPositionalArgumentsAgainstCommand()
:ipt.args
@set ".ipt.num="&@set ".ipt.max=1"
  @if "%.ipt.cmd%" == "I" (@set ".ipt.max=2")
  @if "%.ipt.cmd%" == "D" (@set ".ipt.max=2")
  @if "%.ipt.cmd%" == "P" (@set ".ipt.max=2")
  @if %argc% GTR %.ipt.max% (@call set ".ipt.err=Bad argument `%%argv[%argc%]%%'"&@goto :eof)
@for %%C in (A I D C P) do @if "%%C" == "%.ipt.cmd%" @if NOT defined .ipt.ch (@set ".ipt.err=option `-%.ipt.cmd%' requires a chain"&@goto :eof)
  @if "%.ipt.cmd%" == "P" @if NOT defined .ipt.a2 (@set ".ipt.err=-P requires a chain and a policy"&@goto :eof)
  @if defined .ipt.ch (@call :ipt.chain)
  @if defined .ipt.err (@goto :eof)
  @if "%.ipt.cmd%" == "P" (@goto :eof)
  @if NOT defined .ipt.a2 (@goto :eof)
@set ".ipt.v=%.ipt.a2%"&@call :ipt.kind
  @if NOT "%.ipt.k%" == "num" (@set ".ipt.err=Invalid rule number `%.ipt.a2%'"&@goto :eof)
@set ".ipt.num=%.ipt.a2%"
@goto :eof

@rem ipt.chain(): S in env:.ipt.dir .ipt.err
@rem   chainToFirewallDirection(chainIn.ipt.ch)
:ipt.chain
@set ".ipt.dir="
  @if "%.ipt.ch%" == "INPUT" (@set ".ipt.dir=in")
  @if "%.ipt.ch%" == "OUTPUT" (@set ".ipt.dir=out")
  @if "%.ipt.ch%" == "FORWARD" (@set ".ipt.dir=fwd")
  @if NOT defined .ipt.dir (@set ".ipt.err=No chain/target/match by that name."&@set ".ipt.rc=1"&@goto :eof)
@for %%C in (A I D C) do @if "%%C" == "%.ipt.cmd%" @if "%.ipt.dir%" == "fwd" @set ".ipt.err=FORWARD rules are not supported: Windows Firewall does not filter routed traffic"&@set ".ipt.rc=1"
@goto :eof

@rem ipt.kind(): S in env:.ipt.k
@rem   classifyValueByShape(valueIn.ipt.v)
:ipt.kind
@set ".ipt.k=text"
  @if NOT defined .ipt.v (@goto :eof)
@set ".ipt.t=x%.ipt.v%"
@for %%D in (0 1 2 3 4 5 6 7 8 9) do @call set ".ipt.t=%%.ipt.t:%%D=%%"
  @if "%.ipt.t%" == "x" (@set ".ipt.k=num")
  @if "%.ipt.t%" == "x..." (@set ".ipt.k=quad")
  @if "%.ipt.t%" == "x.../" (@set ".ipt.k=cidr")
@goto :eof

@rem ipt.root(): B in env:.ipt.root
@rem   isElevatedOrDryRun()
:ipt.root
@set ".ipt.root=1"
  @if defined BANIX_DRYRUN (@goto :eof)
@"%WinDir%\System32\net.exe" session >NUL 2>NUL
  @if NOT errorlevel 1 (@goto :eof)
@"%WinDir%\System32\fltmc.exe" >NUL 2>NUL
  @if NOT errorlevel 1 (@goto :eof)
@set ".ipt.root="&@set ".ipt.rc=4"
@set ".ipt.err=can't initialize iptables table `filter': Permission denied (you must be root)"
@goto :eof

@rem ipt.exec(): N in env:.ipt.rc
@rem   runOrPrintNetsh(argumentsIn.ipt.x)
:ipt.exec
  @if defined BANIX_DRYRUN (@echo(+ netsh %.ipt.x%&@goto :eof)
@"%WinDir%\System32\netsh.exe" %.ipt.x% >NUL
  @if errorlevel 1 (@echo(%~n0: netsh refused: netsh %.ipt.x%>&2&@set ".ipt.rc=1")
@goto :eof

@rem ipt.load(): void in env:.ipt.rn .ipt.r[k]
@rem   readRulesNamedLikeIptables()
:ipt.load
@set ".ipt.rn=0"
@for /f "delims=" %%L in ('@call "%WinDir%\System32\netsh.exe" advfirewall firewall show rule name^=all 2^>NUL ^| "%WinDir%\System32\find.exe" "iptables -A "') do @set ".ipt.l=%%L"&@call :ipt.load.l
@set ".ipt.l="
@goto :eof
  :ipt.load.l
@set ".ipt.l=%.ipt.l:*iptables =%"
  @if NOT "%.ipt.l:~0,3%" == "-A " (@goto :eof)
@set /a ".ipt.rn+=1"
@set ".ipt.r[%.ipt.rn%]=%.ipt.l%"
@goto :eof

@rem ipt.policy(): S in env:.ipt.pol.INPUT .ipt.pol.OUTPUT .ipt.pol.FORWARD .ipt.pin .ipt.pout
@rem   readDefaultPoliciesOfCurrentProfile()
:ipt.policy
@set ".ipt.pin=BlockInbound"&@set ".ipt.pout=AllowOutbound"&@set ".ipt.off="
@for /f "tokens=1,2,3" %%A in ('@call "%WinDir%\System32\netsh.exe" advfirewall show currentprofile 2^>NUL') do @call :ipt.policy.l "%%A" "%%B" "%%C"
@set ".ipt.pol.INPUT=DROP"&@set ".ipt.pol.OUTPUT=DROP"&@set ".ipt.pol.FORWARD=DROP"
  @if /i "%.ipt.pin:~0,5%" == "Allow" (@set ".ipt.pol.INPUT=ACCEPT")
  @if /i "%.ipt.pout:~0,5%" == "Allow" (@set ".ipt.pol.OUTPUT=ACCEPT")
  @if defined .ipt.off (@set ".ipt.pol.INPUT=ACCEPT"&@set ".ipt.pol.OUTPUT=ACCEPT")
@for /f "tokens=3" %%V in ('@call "%WinDir%\System32\reg.exe" query "HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" /v IPEnableRouter 2^>NUL') do @if "%%V" == "0x1" @set ".ipt.pol.FORWARD=ACCEPT"
@goto :eof
  :ipt.policy.l
  @if /i "%~1" == "State" @if /i "%~2" == "OFF" (@set ".ipt.off=1")
@for %%W in ("%~2" "%~3") do @for /f "tokens=1,2 delims=," %%X in ("%%~W,") do @for %%P in (BlockInbound BlockInboundAlways AllowInbound) do @if /i "%%X" == "%%P" @set ".ipt.pin=%%X"&@set ".ipt.pout=%%Y"
@goto :eof

@rem ipt.addr(value): S in env:.ipt.a .ipt.err
@rem   normalizeAddressToNetworkSlashLength(addressOrCidr)
:ipt.addr
@set ".ipt.a="&@set ".ipt.v=%~1"&@set ".ipt.al=32"
@call :ipt.kind
  @if "%.ipt.k%" == "quad" (@set ".ipt.aa=%~1")
  @if "%.ipt.k%" == "cidr" (@for /f "tokens=1,2 delims=/" %%A in ("%~1") do @set ".ipt.aa=%%A"&@set ".ipt.al=%%B")
  @if "%.ipt.k%" == "text" (@goto ipt.addr.bad)
  @if "%.ipt.k%" == "num" (@goto ipt.addr.bad)
  @if %.ipt.al% GTR 32 (@goto ipt.addr.bad)
@set ".ipt.a="
@for /f "tokens=1-4 delims=." %%A in ("%.ipt.aa%") do @call :ipt.addr.oct %%A 0&@call :ipt.addr.oct %%B 8&@call :ipt.addr.oct %%C 16&@call :ipt.addr.oct %%D 24
  @if NOT defined .ipt.a (@goto ipt.addr.bad)
@set ".ipt.a=%.ipt.a:~1%/%.ipt.al%"
@goto :eof
  :ipt.addr.oct
  @if %~1 GTR 255 (@set ".ipt.a="&@set ".ipt.al=99"&@goto :eof)
@set /a ".ipt.t=%.ipt.al%-%~2"
  @if %.ipt.t% GTR 8 (@set ".ipt.t=8")
  @if %.ipt.t% LSS 0 (@set ".ipt.t=0")
@set /a ".ipt.t=%~1&((255<<(8-%.ipt.t%))&255)"
  @if NOT "%.ipt.al%" == "99" (@set ".ipt.a=%.ipt.a%.%.ipt.t%")
@goto :eof
  :ipt.addr.bad
@set ".ipt.err=host/network `%~1' not found"
@goto :eof

@rem ipt.spec(): S in env:.ipt.spec .ipt.nx .ipt.err
@rem   canonicalRuleAndNetshArguments(matchOptions)
:ipt.spec
@set ".ipt.spec=-A %.ipt.ch%"&@set ".ipt.nx=dir=%.ipt.dir%"
@set ".ipt.lip=localip"&@set ".ipt.rip=remoteip"&@set ".ipt.lp=localport"&@set ".ipt.rp=remoteport"
  @if "%.ipt.dir%" == "out" (@set ".ipt.lip=remoteip"&@set ".ipt.rip=localip"&@set ".ipt.lp=remoteport"&@set ".ipt.rp=localport")
  @if defined .ipt.s (@call :ipt.addr "%.ipt.s%")
  @if defined .ipt.err (@goto :eof)
  @if defined .ipt.s (@set ".ipt.spec=%.ipt.spec% -s %.ipt.a%"&@set ".ipt.nx=%.ipt.nx% %.ipt.rip%=%.ipt.a%")
  @if defined .ipt.d (@call :ipt.addr "%.ipt.d%")
  @if defined .ipt.err (@goto :eof)
  @if defined .ipt.d (@set ".ipt.spec=%.ipt.spec% -d %.ipt.a%"&@set ".ipt.nx=%.ipt.nx% %.ipt.lip%=%.ipt.a%")
@call :ipt.proto
  @if defined .ipt.err (@goto :eof)
  @if defined .ipt.pp (@set ".ipt.spec=%.ipt.spec% -p %.ipt.pp%")
  @if NOT defined .ipt.sp @if NOT defined .ipt.dp (@goto ipt.spec.icmp)
  @if NOT "%.ipt.pp%" == "tcp" @if NOT "%.ipt.pp%" == "udp" (@set ".ipt.err=--sport and --dport need -p tcp or -p udp"&@goto :eof)
  @if defined .ipt.mp (@set ".ipt.spec=%.ipt.spec% -m multiport") else (@set ".ipt.spec=%.ipt.spec% -m %.ipt.pp%")
@set ".ipt.pk=sport"&@set ".ipt.pv=%.ipt.sp%"&@set ".ipt.pn=%.ipt.rp%"&@call :ipt.port
  @if defined .ipt.err (@goto :eof)
@set ".ipt.pk=dport"&@set ".ipt.pv=%.ipt.dp%"&@set ".ipt.pn=%.ipt.lp%"&@call :ipt.port
  @if defined .ipt.err (@goto :eof)
  :ipt.spec.icmp
  @if NOT defined .ipt.ic (@goto ipt.spec.j)
  @if NOT "%.ipt.pp%" == "icmp" (@set ".ipt.err=--icmp-type needs -p icmp"&@goto :eof)
@set ".ipt.icn="
@for %%T in ("echo-reply 0" "destination-unreachable 3" "source-quench 4" "redirect 5" "echo-request 8" "time-exceeded 11" "parameter-problem 12" "timestamp-request 13" "timestamp-reply 14") do @for /f "tokens=1,2" %%A in (%%T) do @if /i "%%A" == "%.ipt.ic%" @set ".ipt.icn=%%B"
@set ".ipt.v=%.ipt.ic%"&@call :ipt.kind
  @if "%.ipt.k%" == "num" (@set ".ipt.icn=%.ipt.ic%")
  @if NOT defined .ipt.icn (@set ".ipt.err=Invalid ICMP type `%.ipt.ic%'"&@goto :eof)
@set ".ipt.spec=%.ipt.spec% -m icmp --icmp-type %.ipt.icn%"&@set ".ipt.np=icmpv4:%.ipt.icn%,any"
  :ipt.spec.j
  @if defined .ipt.np (@set ".ipt.nx=%.ipt.nx% protocol=%.ipt.np%")
  @if NOT defined .ipt.j (@set ".ipt.err=Windows Firewall needs a target: -j ACCEPT, DROP or REJECT"&@goto :eof)
@set ".ipt.act="
  @if "%.ipt.j%" == "ACCEPT" (@set ".ipt.act=allow")
  @if "%.ipt.j%" == "DROP" (@set ".ipt.act=block")
  @if "%.ipt.j%" == "REJECT" (@set ".ipt.act=block")
  @if NOT defined .ipt.act (@set ".ipt.err=Couldn't load target `%.ipt.j%':No such file or directory"&@goto :eof)
@set ".ipt.spec=%.ipt.spec% -j %.ipt.j%"
@set ".ipt.nx=%.ipt.nx% action=%.ipt.act%"
@goto :eof

@rem ipt.proto(): S in env:.ipt.pp .ipt.nx .ipt.err
@rem   checkProtocolAndAddItToNetshArguments(protocolIn.ipt.p)
:ipt.proto
@set ".ipt.pp="&@set ".ipt.np="
  @if NOT defined .ipt.p (@goto :eof)
@for %%P in (tcp udp icmp all) do @if /i "%%P" == "%.ipt.p%" @set ".ipt.pp=%%P"
@set ".ipt.v=%.ipt.p%"&@call :ipt.kind
  @if "%.ipt.k%" == "num" (@set ".ipt.pp=%.ipt.p%")
  @if NOT defined .ipt.pp (@set ".ipt.err=unknown protocol `%.ipt.p%' specified"&@goto :eof)
  @if "%.ipt.pp%" == "all" (@set ".ipt.pp="&@goto :eof)
  @if "%.ipt.pp%" == "icmp" (@set ".ipt.np=icmpv4"&@goto :eof)
@set ".ipt.np=%.ipt.pp%"
@goto :eof

@rem ipt.port(): S in env:.ipt.spec .ipt.nx .ipt.err
@rem   addPortMatch(keyIn.ipt.pk, valueIn.ipt.pv, netshKeyIn.ipt.pn)
:ipt.port
  @if NOT defined .ipt.pv (@goto :eof)
@set ".ipt.v=%.ipt.pv::=%"
@set ".ipt.v=%.ipt.v:,=%"
@call :ipt.kind
  @if NOT "%.ipt.k%" == "num" (@set ".ipt.err=invalid port/service `%.ipt.pv%' specified"&@goto :eof)
  @if defined .ipt.mp (@set ".ipt.spec=%.ipt.spec% --%.ipt.pk%s %.ipt.pv%") else (@set ".ipt.spec=%.ipt.spec% --%.ipt.pk% %.ipt.pv%")
  @if NOT defined .ipt.mp @if NOT "%.ipt.pv:,=%" == "%.ipt.pv%" (@set ".ipt.err=multiple ports need -m multiport --%.ipt.pk%s"&@goto :eof)
@set ".ipt.nx=%.ipt.nx% %.ipt.pn%=%.ipt.pv::=-%"
@goto :eof

@rem ipt.do.A(): N in env:.ipt.rc
@rem   appendRule()
:ipt.do.A
  :ipt.do.I
@call :ipt.spec
  @if defined .ipt.err (@goto :eof)
@call :ipt.root
  @if NOT defined .ipt.root (@goto :eof)
@set .ipt.x=advfirewall firewall add rule name="iptables %.ipt.spec%" %.ipt.nx% enable=yes profile=any
@goto ipt.exec

@rem ipt.do.C(): N in env:.ipt.rc
@rem   checkRuleExists()
:ipt.do.C
@call :ipt.spec
  @if defined .ipt.err (@goto :eof)
@call :ipt.find
  @if NOT defined .ipt.hit (@set ".ipt.err=Bad rule (does a matching rule exist in that chain?)."&@set ".ipt.rc=1")
@goto :eof

@rem ipt.find(): N in env:.ipt.hit
@rem   findRuleBySpecification(specIn.ipt.spec)
:ipt.find
@set ".ipt.hit="
@call :ipt.load
@for /l %%K in (1,1,%.ipt.rn%) do @if NOT defined .ipt.hit @call :ipt.find.k %%K
@goto :eof
  :ipt.find.k
@call set ".ipt.t=%%.ipt.r[%~1]%%"
  @if "%.ipt.t%" == "%.ipt.spec%" (@set ".ipt.hit=%~1")
@goto :eof

@rem ipt.do.D(): N in env:.ipt.rc
@rem   deleteRuleBySpecificationOrNumber()
:ipt.do.D
  @if defined .ipt.num (@goto ipt.do.D.num)
@call :ipt.spec
  @if defined .ipt.err (@goto :eof)
@call :ipt.find
  @if NOT defined .ipt.hit (@set ".ipt.err=Bad rule (does a matching rule exist in that chain?)."&@set ".ipt.rc=1"&@goto :eof)
@goto ipt.do.D.run
  :ipt.do.D.num
@call :ipt.load
@set ".ipt.hit="&@set ".ipt.cnt=0"
@for /l %%K in (1,1,%.ipt.rn%) do @call :ipt.do.D.k %%K
  @if NOT defined .ipt.hit (@set ".ipt.err=Index of deletion too big."&@set ".ipt.rc=1"&@goto :eof)
@call set ".ipt.spec=%%.ipt.r[%.ipt.hit%]%%"
  :ipt.do.D.run
@call :ipt.root
  @if NOT defined .ipt.root (@goto :eof)
@set .ipt.x=advfirewall firewall delete rule name="iptables %.ipt.spec%"
@goto ipt.exec
  :ipt.do.D.k
@call set ".ipt.t=%%.ipt.r[%~1]%%"
@for /f "tokens=2" %%C in ("%.ipt.t%") do @if "%%C" == "%.ipt.ch%" @set /a ".ipt.cnt+=1"
  @if "%.ipt.cnt%" == "%.ipt.num%" @if NOT defined .ipt.hit (@set ".ipt.hit=%~1")
@goto :eof

@rem ipt.do.F(): N in env:.ipt.rc
@rem   deleteEveryRuleOfChainOrAll()
:ipt.do.F
@call :ipt.root
  @if NOT defined .ipt.root (@goto :eof)
@call :ipt.load
@for /l %%K in (1,1,%.ipt.rn%) do @call :ipt.do.F.k %%K
@goto :eof
  :ipt.do.F.k
@call set ".ipt.spec=%%.ipt.r[%~1]%%"
@for /f "tokens=2" %%C in ("%.ipt.spec%") do @set ".ipt.t=%%C"
  @if defined .ipt.ch @if NOT "%.ipt.t%" == "%.ipt.ch%" (@goto :eof)
@set .ipt.x=advfirewall firewall delete rule name="iptables %.ipt.spec%"
  @if defined BANIX_DRYRUN (@goto ipt.exec)
@"%WinDir%\System32\netsh.exe" %.ipt.x% >NUL 2>NUL
@goto :eof

@rem ipt.do.Z(): N in env:.ipt.rc
@rem   zeroCountersWhichWindowsDoesNotKeep()
:ipt.do.Z
@goto :eof

@rem ipt.do.P(): N in env:.ipt.rc
@rem   setDefaultPolicyOfChain()
:ipt.do.P
  @if "%.ipt.dir%" == "fwd" (@set ".ipt.err=the FORWARD policy follows IPEnableRouter and cannot be set here"&@set ".ipt.rc=1"&@goto :eof)
@set ".ipt.act="
  @if "%.ipt.a2%" == "ACCEPT" (@set ".ipt.act=Allow")
  @if "%.ipt.a2%" == "DROP" (@set ".ipt.act=Block")
  @if NOT defined .ipt.act (@set ".ipt.err=Bad policy name. Run `dmesg' for more information."&@set ".ipt.rc=1"&@goto :eof)
@call :ipt.root
  @if NOT defined .ipt.root (@goto :eof)
@call :ipt.policy
  @if "%.ipt.dir%" == "in" (@set ".ipt.pin=%.ipt.act%Inbound") else (@set ".ipt.pout=%.ipt.act%Outbound")
@set ".ipt.x=advfirewall set allprofiles firewallpolicy %.ipt.pin%,%.ipt.pout%"
@goto ipt.exec

@rem ipt.do.S(): N in env:.ipt.rc
@rem   printRulesAsCommands()
:ipt.do.S
@call :ipt.policy
@call :ipt.load
@for %%C in (INPUT FORWARD OUTPUT) do @if NOT defined .ipt.ch @call echo -P %%C %%.ipt.pol.%%C%%
@for %%C in (INPUT FORWARD OUTPUT) do @if "%%C" == "%.ipt.ch%" @call echo -P %%C %%.ipt.pol.%%C%%
@for /l %%K in (1,1,%.ipt.rn%) do @call :ipt.do.S.k %%K
@goto :eof
  :ipt.do.S.k
@call set ".ipt.t=%%.ipt.r[%~1]%%"
@for /f "tokens=2" %%C in ("%.ipt.t%") do @set ".ipt.c=%%C"
  @if defined .ipt.ch @if NOT "%.ipt.c%" == "%.ipt.ch%" (@goto :eof)
@echo(%.ipt.t%
@goto :eof

@rem ipt.do.L(): N in env:.ipt.rc
@rem   printChainsAsTables()
:ipt.do.L
@call :ipt.policy
@call :ipt.load
@set ".ipt.first=1"
@for %%C in (INPUT FORWARD OUTPUT) do @if NOT defined .ipt.ch @call :ipt.do.L.chain %%C
@for %%C in (INPUT FORWARD OUTPUT) do @if "%%C" == "%.ipt.ch%" @call :ipt.do.L.chain %%C
@goto :eof
  :ipt.do.L.chain
  @if defined .ipt.first (@goto ipt.do.L.head)
@echo(
  :ipt.do.L.head
@set ".ipt.first="&@set ".ipt.cnt=0"&@set ".ipt.c=%~1"
@call set ".ipt.t=%%.ipt.pol.%~1%%"
@echo(Chain %~1 (policy %.ipt.t%)
@set ".ipt.h=target     prot opt source               destination"
  @if defined .ipt.ln (@set ".ipt.h=num  %.ipt.h%")
@echo(%.ipt.h%
@for /l %%K in (1,1,%.ipt.rn%) do @call :ipt.do.L.k %%K
@goto :eof
  :ipt.do.L.k
@call set ".ipt.t=%%.ipt.r[%~1]%%"
@for /f "tokens=2" %%C in ("%.ipt.t%") do @if NOT "%%C" == "%.ipt.c%" @goto :eof
@set /a ".ipt.cnt+=1"
@for %%F in (s d p sp dp mp ic j key) do @set ".ipt.f.%%F="
@for %%T in (%.ipt.t:,={c}%) do @call :ipt.do.L.tok %%T
@set ".ipt.f.x="
  @if defined .ipt.f.mp @if defined .ipt.f.sp (@set ".ipt.f.x=%.ipt.f.x% sports %.ipt.f.sp:{c}=,%")
  @if defined .ipt.f.mp @if defined .ipt.f.dp (@set ".ipt.f.x=%.ipt.f.x% dports %.ipt.f.dp:{c}=,%")
  @if defined .ipt.f.mp (@set ".ipt.f.x= multiport%.ipt.f.x%")
  @if NOT defined .ipt.f.mp @if defined .ipt.f.sp (@call :ipt.do.L.pt spt %.ipt.f.sp%)
  @if NOT defined .ipt.f.mp @if defined .ipt.f.dp (@call :ipt.do.L.pt dpt %.ipt.f.dp%)
  @if NOT defined .ipt.f.mp @if defined .ipt.f.x (@set ".ipt.f.x= %.ipt.f.p%%.ipt.f.x%")
  @if defined .ipt.f.ic (@set ".ipt.f.x= icmptype %.ipt.f.ic%")
  @if NOT defined .ipt.f.p (@set ".ipt.f.p=all")
@call :ipt.do.L.host s
@call :ipt.do.L.host d
@set ".ipt.f.j=%.ipt.f.j%           "&@set ".ipt.f.p=%.ipt.f.p%     "&@set ".ipt.f.s=%.ipt.f.s%                     "&@set ".ipt.f.d=%.ipt.f.d%                     "
@set ".ipt.t=%.ipt.f.j:~0,11%%.ipt.f.p:~0,5%--  %.ipt.f.s:~0,21%%.ipt.f.d:~0,20%%.ipt.f.x%"
  @if defined .ipt.ln (@set ".ipt.f.n=%.ipt.cnt%     ")
  @if defined .ipt.ln (@call set ".ipt.t=%%.ipt.f.n:~0,5%%%.ipt.t%")
@echo(%.ipt.t%
@goto :eof
  :ipt.do.L.tok
  @if defined .ipt.f.key (@set ".ipt.f.%.ipt.f.key%=%~1"&@set ".ipt.f.key="&@goto :eof)
  @if "%~1" == "multiport" (@set ".ipt.f.mp=1"&@goto :eof)
@for %%P in ("-s s" "-d d" "-p p" "--sport sp" "--sports sp" "--dport dp" "--dports dp" "--icmp-type ic" "-j j") do @for /f "tokens=1,2" %%A in (%%P) do @if "%%A" == "%~1" @set ".ipt.f.key=%%B"
@goto :eof
  :ipt.do.L.pt
@set ".ipt.t=%~2"
  @if NOT "%.ipt.t::=%" == "%.ipt.t%" (@set ".ipt.f.x=%.ipt.f.x% %~1s:%~2"&@goto :eof)
@set ".ipt.f.x=%.ipt.f.x% %~1:%~2"
@goto :eof
  :ipt.do.L.host
@call set ".ipt.t=%%.ipt.f.%~1%%"
  @if NOT defined .ipt.t (@set ".ipt.t=0.0.0.0/0")
  @if "%.ipt.t:~-3%" == "/32" (@set ".ipt.t=%.ipt.t:~0,-3%")
  @if "%.ipt.t%" == "0.0.0.0/0" @if NOT defined .ipt.n (@set ".ipt.t=anywhere")
@set ".ipt.f.%~1=%.ipt.t%"
@goto :eof

@rem ipt.clean(): void
@rem   removeCommandVariables()
:ipt.clean
@for %%P in (.ipt. argv[ argk[) do @for /f "delims==" %%V in ('@set %%P 2^>NUL') do @set "%%V="
@set "argc="
@goto :eof

@rem argp.parse(args...): goto main
@rem   parseCommandLineArgumentsInCallerFrame(commandLine)
:.argp.parse
@set ".argp.src=%~f0"&@set ".argp.name=%~n0"&@set ".argp.cli="
  @if NOT exist "%~f0" (@for %%E in (.cmd .bat) do @if exist "%~f0%%E" @set ".argp.src=%~f0%%E")
  :.argp.parse.init
@call "%~dp0..\..\.balib\argp\argp.cmd" :.argp.begin
  @if defined .argp.err (@goto .argp.parse.fail)
  :.argp.parse.cap
@call "%~dp0..\..\.balib\argp\argp.cmd" :.argp.cap.pre
@(
  @echo on
  @for %%# in (%%#) do rem # %1 #
) >"%.argp.tmp%"
@call "%~dp0..\..\.balib\argp\argp.cmd" :.argp.cap.post
  @if defined .argp.end (@goto .argp.parse.run)
@shift /1
@goto .argp.parse.cap
  :.argp.parse.run
@call "%~dp0..\..\.balib\argp\argp.cmd" :.argp.step
  @if defined .argp.err (@goto .argp.parse.fail)
  @if defined .argp.done (@goto .argp.parse.done)
@call :%.argp.hit%
  @if defined .argp.halt (@set ".argp.halt="&@goto .std.err.out)
@goto .argp.parse.run
  :.argp.parse.done
  @if defined .argp.cli (@echo(argc=%argc%&@call "%~dp0..\..\.balib\argp\argp.cmd" :.argp.clean&@set "ERRORLEVEL=0"&@goto .std.err.out)
@call "%~dp0..\..\.balib\argp\argp.cmd" :.argp.clean
@goto main
  :.argp.parse.fail
@call "%~dp0..\..\.balib\argp\argp.cmd" :.argp.fail.out
@goto .std.err.out

@rem argp.next(): void
@rem   returnFromHandlerToParser()
:.argp.next
@goto :eof

@rem argp.stop(): void in env:.argp.halt
@rem   endProgramFromHandler()
:.argp.stop
@call "%~dp0..\..\.balib\argp\argp.cmd" :.argp.clean all
@set ".argp.halt=1"&@goto :eof

@rem argp.take(): goto .argp.ret
@rem   takeValueForHandler()
:.argp.take
@call "%~dp0..\..\.balib\argp\argp.cmd" :.argp.pop
@goto %.argp.ret%

@rem argp.peek(): goto .argp.ret
@rem   lookAtNextWordForHandler()
:.argp.peek
@call "%~dp0..\..\.balib\argp\argp.cmd" :.argp.look
@goto %.argp.ret%

@rem argp.need(): void in env:.argp.halt ERRORLEVEL
@rem   failForMissingValue()
:.argp.need
@call "%~dp0..\..\.balib\argp\argp.cmd" :.argp.need.err
  :.argp.fail
@call "%~dp0..\..\.balib\argp\argp.cmd" :.argp.fail.out
@set ".argp.halt=1"&@goto :eof

@rem std.errOut(): N in env:ERRORLEVEL
@rem   returnFrozenErrorLevel()
:.std.err.out
  @set "ERRORLEVEL="&@call "%WinDir%\System32\cmd.exe" /D /K @exit /B %ERRORLEVEL%
