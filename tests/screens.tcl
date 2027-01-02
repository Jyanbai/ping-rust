# 画面走查脚本（system_screens.exp、users_menu.exp）共用的过程：等画面、核对文字、把真实画面打进 CI 日志。
# 调用方 source 之后设置 color（真时保留颜色码），再 spawn 菜单。
set timeout 60
log_user 0
match_max -d 200000
set color 0
set main {服务端管理.*?  请选择: }
set pause {按回车继续\.\.\.}

proc fail {message} {
    puts stderr "\n[file tail $::argv0]: $message"
    exit 1
}
proc choose {value} { send -- "$value\r" }
proc wait_for {pattern stage} {
    expect {
        -re $pattern { return $expect_out(buffer) }
        eof { fail "ended before $stage" }
        timeout { fail "timed out before $stage" }
    }
}
# 打印最后一次清屏之后的文字；日志里的分享链接、二维码、地址、主机名和长串换成占位文字。
proc show {label screen} {
    global color
    set start [string last "\x1b\[2J" $screen]
    if {$start >= 0} { set screen [string range $screen [expr {$start + 4}] end] }
    if {!$color} { regsub -all {\x1b\[[0-9;?]*[A-Za-z]} $screen {} screen }
    regsub -all {(^|[ \t]|m)(?!https://github\.com/)[a-z0-9+]+://[^\r\n\x1b]+} $screen {\1<分享链接已隐藏>} screen
    # 二维码里就是分享链接，整块换掉（字符写成转义，不受脚本编码影响）。
    regsub -all -line {^[^\n]*[\u2588\u2580\u2584][^\n]*$} $screen {  <二维码已隐藏>} screen
    regsub -all {[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}} $screen {<UUID>} screen
    regsub -all {\m[0-9]{1,3}(\.[0-9]{1,3}){3}\M} $screen {<IPv4>} screen
    regsub -all {\m[A-Za-z0-9+/_=]{32,}} $screen {<已隐藏>} screen
    regsub -all -line {^([A-Z][a-z]{2} [ 0-9]{2} [0-9:]{8}) [^ ]+ } $screen {\1 server } screen
    puts "\n===== $label ====="
    puts [string map {"\r" ""} $screen]
}
proc require {screen texts stage} {
    regsub -all {\x1b\[[0-9;?]*[A-Za-z]} $screen {} screen
    foreach text $texts {
        if {[string first $text $screen] < 0} { fail "$stage 缺少“$text”\n$screen" }
    }
    foreach text {{（输入 0 返回）} 二进制=true {Created symlink}} {
        if {[string first $text $screen] >= 0} { fail "$stage 仍有“$text”" }
    }
}
# 选一项，等到 pattern，核对必须出现的文字并打印。
proc open_page {value pattern label texts} {
    choose $value
    set screen [wait_for $pattern $label]
    require $screen $texts $label
    show $label $screen
    return $screen
}
# 结果页：打印后按回车，回到 back。
proc result {value label texts back} {
    global pause
    set screen [open_page $value $pause $label $texts]
    choose ""
    wait_for $back "page after $label"
    return $screen
}
proc finish {} {
    choose 0
    wait_for {已退出} "menu exit"
    expect {
        eof {}
        timeout { fail "menu did not exit" }
    }
    set result [wait]
    if {[lindex $result 2] != 0 || [lindex $result 3] != 0} { fail "menu exited unsuccessfully: $result" }
}
