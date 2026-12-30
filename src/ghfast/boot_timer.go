//go:build linux

package main

// 2 小时周期到点用的等待设施。
//
// 为什么不用 time.Ticker：Ticker 走 CLOCK_MONOTONIC，整机 suspend 期间这个时钟停走。
// 2026-12-30 设备实测同一时刻 /proc/uptime(BOOTTIME)=29608s、MONOTONIC=6470s，
// 用 Ticker 排 2 小时会被睡眠拖成十几个小时，拉表时机完全跑偏。
//
// 这里两条腿配合：
//  1. RTC 闹钟：到点前把设备从深度睡眠叫醒（/sys/class/rtc/rtc0/wakealarm，按绝对秒写）；
//  2. timerfd + CLOCK_BOOTTIME：阻塞读一次，BOOTTIME 含睡眠时长，醒来即到点。
// 全程不轮询、不心跳、不 sleep 切片；到点后重新登记下一轮。

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	rtcWakealarmPath = "/sys/class/rtc/rtc0/wakealarm"
	rtcSinceEpoch    = "/sys/class/rtc/rtc0/since_epoch"
	clockBoottime    = 7       // CLOCK_BOOTTIME
	timerfdCloexec   = 0x80000 // TFD_CLOEXEC
)

type itimerspec struct {
	interval syscall.Timespec
	value    syscall.Timespec
}

// waitBoottime 阻塞等待 d 的 BOOTTIME 时长（含整机睡眠），到点返回；不轮询。
func waitBoottime(d time.Duration) error {
	fd, _, errno := syscall.Syscall(syscall.SYS_TIMERFD_CREATE, clockBoottime, timerfdCloexec, 0)
	if errno != 0 {
		return fmt.Errorf("timerfd_create: %v", errno)
	}
	defer syscall.Close(int(fd))

	its := itimerspec{value: syscall.Timespec{Sec: int64(d / time.Second), Nsec: int64(d % time.Second)}}
	if _, _, errno := syscall.Syscall6(syscall.SYS_TIMERFD_SETTIME, fd, 0, uintptr(unsafe.Pointer(&its)), 0, 0, 0); errno != 0 {
		return fmt.Errorf("timerfd_settime: %v", errno)
	}

	var buf [8]byte
	for {
		n, err := syscall.Read(int(fd), buf[:])
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("timerfd read: %v", err)
		}
		if n == 8 {
			return nil
		}
	}
}

// setRtcWakealarm 登记 d 之后的 RTC 闹钟（绝对秒）。
func setRtcWakealarm(d time.Duration) error {
	clearRtcWakealarm()
	b, err := os.ReadFile(rtcSinceEpoch)
	if err != nil {
		return fmt.Errorf("读 since_epoch：%v", err)
	}
	now, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return fmt.Errorf("解析 since_epoch：%v", err)
	}
	target := now + int64(d/time.Second)
	if err := os.WriteFile(rtcWakealarmPath, []byte(strconv.FormatInt(target, 10)), 0644); err != nil {
		return fmt.Errorf("写 wakealarm：%v", err)
	}
	return nil
}

// clearRtcWakealarm 撤掉闹钟（写 0 是通用撤除写法）。
func clearRtcWakealarm() error {
	if err := os.WriteFile(rtcWakealarmPath, []byte("0"), 0644); err != nil {
		return fmt.Errorf("清 wakealarm：%v", err)
	}
	return nil
}
