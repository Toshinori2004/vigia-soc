# SPDX-License-Identifier: Apache-2.0
#
# Pruebas Pester (3.4, el integrado en Windows PowerShell 5.1) del modulo de
# respuesta supervisada windows_respond.ps1. No tocan el firewall ni matan
# procesos reales: las costuras de efecto (netsh, Stop-Process) estan aisladas
# en funciones internas que aqui se interceptan con Mock.
#
#   Invoke-Pester -Script .\tests\windows_respond.Tests.ps1

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
. "$here/../collectors/windows_respond.ps1"

Describe 'Test-VigiaIp (validacion de IPv4)' {
    It 'acepta una IPv4 valida' {
        Test-VigiaIp '203.0.113.7' | Should Be $true
    }
    It 'acepta los extremos 0 y 255' {
        Test-VigiaIp '255.255.255.0' | Should Be $true
    }
    It 'rechaza un octeto fuera de rango' {
        Test-VigiaIp '203.0.113.300' | Should Be $false
    }
    It 'rechaza un nombre de host (no es IP)' {
        Test-VigiaIp 'PC-CASA' | Should Be $false
    }
    It 'rechaza una cadena vacia' {
        Test-VigiaIp '' | Should Be $false
    }
}

Describe 'Test-VigiaBlockableIp (no bloquear objetivos peligrosos)' {
    $locales = @('192.168.1.50', '10.0.0.5')
    It 'permite bloquear una IP publica atacante' {
        Test-VigiaBlockableIp '203.0.113.7' $locales | Should Be $true
    }
    It 'rechaza el loopback (no encerrarse a si mismo)' {
        Test-VigiaBlockableIp '127.0.0.1' $locales | Should Be $false
    }
    It 'rechaza 0.0.0.0' {
        Test-VigiaBlockableIp '0.0.0.0' $locales | Should Be $false
    }
    It 'rechaza una IP propia del equipo' {
        Test-VigiaBlockableIp '192.168.1.50' $locales | Should Be $false
    }
}

Describe 'Test-VigiaProtectedPid (PIDs del sistema intocables)' {
    $protegidos = Get-VigiaProtectedPid
    It 'protege el PID 0 (System Idle)' {
        Test-VigiaProtectedPid 0 $protegidos | Should Be $true
    }
    It 'protege el PID 4 (System)' {
        Test-VigiaProtectedPid 4 $protegidos | Should Be $true
    }
    It 'protege el propio proceso' {
        Test-VigiaProtectedPid $PID $protegidos | Should Be $true
    }
    It 'permite un PID de usuario normal' {
        Test-VigiaProtectedPid 40000 $protegidos | Should Be $false
    }
}

Describe 'New-VigiaResponsePlan (plan sin ejecutar nada)' {
    It 'arma un plan de bloqueo de IP con comando reversible' {
        $plan = New-VigiaResponsePlan 'block_ip' @{ ip = '203.0.113.7' }
        $plan.Action     | Should Be 'block_ip'
        $plan.Reversible | Should Be $true
        $plan.Command    | Should Match '203\.0\.113\.7'
    }
    It 'un plan de kill lleva el PID y marca que NO es reversible' {
        $plan = New-VigiaResponsePlan 'kill_process' @{ pid = 40000 }
        $plan.Action     | Should Be 'kill_process'
        $plan.Reversible | Should Be $false
        $plan.Command    | Should Match '40000'
    }
    It 'rechaza una accion desconocida' {
        { New-VigiaResponsePlan 'formatear_disco' @{} } | Should Throw
    }
}

Describe 'Block-VigiaIp (bloqueo supervisado)' {
    Mock Invoke-VigiaNetshBlock { return $true } -Verifiable

    It 'rechaza una IP con formato invalido y NO toca el firewall' {
        $r = Block-VigiaIp -IpAddress 'no-ip'
        $r.Ok       | Should Be $false
        $r.Executed | Should Be $false
        Assert-MockCalled Invoke-VigiaNetshBlock -Times 0 -Scope It
    }
    It 'rechaza el loopback y NO toca el firewall' {
        $r = Block-VigiaIp -IpAddress '127.0.0.1'
        $r.Ok       | Should Be $false
        $r.Executed | Should Be $false
        Assert-MockCalled Invoke-VigiaNetshBlock -Times 0 -Scope It
    }
    It 'con -WhatIf simula: plan ok pero NO ejecuta (dry-run por defecto)' {
        $r = Block-VigiaIp -IpAddress '203.0.113.7' -WhatIf
        $r.Ok       | Should Be $true
        $r.Executed | Should Be $false
        Assert-MockCalled Invoke-VigiaNetshBlock -Times 0 -Scope It
    }
    It 'al ejecutar una IP publica valida llama al firewall una vez' {
        $r = Block-VigiaIp -IpAddress '203.0.113.7'
        $r.Ok       | Should Be $true
        $r.Executed | Should Be $true
        Assert-MockCalled Invoke-VigiaNetshBlock -Times 1 -Scope It
    }
}

Describe 'Stop-VigiaProcess (contencion supervisada)' {
    Mock Stop-Process { }

    It 'rechaza un PID protegido sin llamar a Stop-Process' {
        $r = Stop-VigiaProcess -ProcessId 4
        $r.Ok       | Should Be $false
        $r.Executed | Should Be $false
        Assert-MockCalled Stop-Process -Times 0 -Scope It
    }
    It 'con -WhatIf no mata el proceso (simulado)' {
        $r = Stop-VigiaProcess -ProcessId 40000 -WhatIf
        $r.Executed | Should Be $false
        Assert-MockCalled Stop-Process -Times 0 -Scope It
    }
    It 'un PID normal se finaliza (Stop-Process llamado una vez)' {
        $r = Stop-VigiaProcess -ProcessId 40000
        $r.Ok       | Should Be $true
        $r.Executed | Should Be $true
        Assert-MockCalled Stop-Process -Times 1 -Scope It
    }
}
