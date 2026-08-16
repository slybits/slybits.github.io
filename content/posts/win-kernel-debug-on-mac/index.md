---
layout: post
title:  "Windows Kernel Debugging on a MacBook"
weight: 1
categories: blog
---
**Requirements**
1.	MacBook (Intel-based)
2.	Virtualbox
3.	Windows 11 ISO (Fresh installation)

## Introduction

The best things in life, they say, comes free. Such it is in this case too, well, except for the MacBook. Other than that though seriously, all you need to debug the Windows Kernel on a Macbook, is free. Let’s get into it.

I have always been a lover of machines that are powerful and rugged, yet look compact, sleek and elegant, hence my love for MacBooks. I own a Mackbook Pro 2019 (64GB RAM, multi-core Intel Core i9) which I often use as a lab for personal projects involving Malware Research, Reverse Engineering, Shellcoding, Red Team lab and more. With its capabilities, it can run quite a lot of VMs concurrently without breaking a sweat.  
So when the need for Windows kernel research came up, it was only natural to want to keep it on this Macbook, as opposed to hoping to a different hardware entirely.

I looked around the internet but found no solution or guide that speaks to my unique situation. As a result, I decided to take matters into my own hands, and eventually I found a way to debug the Windows OS on one VM (debugee) through another VM (debugger), with both VMs running on the same MacBook Pro host.  
Virtualizing (not emulating) Intel-based VMs on newer Macs as of this moment of writing is impractical, so what this means especially for the avid reader is that this article is centered around Intel based Macbook (Although you can try it on ARM Macs too). Additionally, while this article is based on Windows 11, please note that you can implement the steps for Windows 10 as well.

&nbsp;&nbsp;
## Phase 1: Configure VirtualBox and Install Windows 11 OS

**Step 1:** Download and Install Virtualbox and its guest additions. Then go to Network Manager (**File -> Tools -> Network Manager**) and create a Host-Only network subnet.



![Host-Only Network](images/oracle-netman.png) 

&nbsp;

**Step 2:** Download Windows 11 ISO file from Microsoft. Then create and configure a Windows 11 VM ensuring to select the downloaded Win 11 ISO file in the ISO Image section.
 


![Create VM](images/create-vm.png) 

 
In addition, configure the VM with 2 network adapters: 

***Adapter 1 -> NAT***

***Adapter 2 -> Host-only Network***, and ensure the Name matches the Host network created in the previous step



![Select Adapter](images/hostnet.png) 

&nbsp;
 
**Step 3:** Power on the machine and follow the instructions to install the Windows OS.



![Win11 Installing](images/win11-install.png) 


 
After installation is done, install the Guest Additions to the VM (**Devices -> Insert Guest Additions CD Image…**), power it off and then create a Snapshot of the VM.

&nbsp;&nbsp;

&nbsp;&nbsp;

## Phase 2: Clone the VM and Make Necessary Configurations

**Step 1:** Make a Clone of the Windows 11 VM (***Right-click on the VM*** **-> Select Clone**)

- Give it a distinctive name for easy identification
- Ensure the Clone Type is Full Clone
- Select Generate new MAC addresses for all network adapters for the MAC Address Policy
&nbsp;

![Clone VM](images/clone-vm.png) 

&nbsp;
 
Once the cloning is done, deactivate the NAT adapter on the clone (Debugee).
In addition, ensure you uncheck the Enable Secure Boot box to turn off Secure Boot
&nbsp;

![Secure Boot Off](images/secboot-off.png) 

&nbsp;

**Step 2:** Power on both VMs (Debugger and Debugee) and start command prompt as Admin.

On the Debugger VM’s CMD shell:
- run `sysdm.cpl` and on the System Properties windows, click on **Advanced -> Environment Variables -> New (System variables)**

In the resultant window: 
- Set Variable name to `_NT_SYMBOL_PATH` 
- Set Variable value to `srv*c:\symbols*http://msdl.microsoft.com/download/symbols`
- Hit OK all through to accept the input


![Symbols Env. Variable](images/envar.png) 


 
***Note:*** Since C:\symbols was referenced in the environment variable, ensure you create **symbols** folder in the C:\ drive


**Step 3:** Install Windbg Preview to the VM from the Microsoft Store (Google how to, if you need assistance on this)

**Step 4:** Still on the Debugger VM, execute `ipconfig` in the CMD window to obtain the IP address of the machine. 

&nbsp;
### Now on the Debugee VM…

**Step 5:** In the Admin CMD window, run `bcdedit /dbgsettings NET HOSTIP:<IP from Step 4 above> PORT:50000`

In my case it is `bcdedit dbgsettings NET HOSTIP:192.168.56.13 PORT:50000`

Then run `bcdedit /debug on`

**Step 6:** Launch Device Manager, navigate to Network Adapters and double click on the VM’s adapter that is connected to the Host-Only network. Under the General tab, look for the value associated with the Location info. The numeric component of this value is what we need.  
In my case it is PCI bus 0, device 8, function 0. As a result the numeric component needed is **0 8 0**

Then execute the following in the CMD shell: `bcdedit /set "{dbgsettings}" busparams <numeric location value>`.
In my case, it is `bcdedit /set "{dbgsettings}" busparams 0.8.0`

Finally run `bcdedit /dbgsettings` to ensure your configurations are correctly set



![BCDEdit](images/bcdedit.png) 


 
With everything the way it should be, copy the long alpha-numeric value for **key** in the output to your Host computer…..or you can memorize it too. 
Finally, turn off the Debugee VM

&nbsp;&nbsp;

&nbsp;&nbsp;

## Phase 3: The Moment of Truth

**Step 1:** Back on the Debugger VM, launch the Windbg you previously installed (in Step 3 above)
Navigate to **File -> Start debugging -> Attach to kernel**. 

On the Net tab, enter 50000 for Port number and the saved alpha-numeric value from the previous phase for Key and hit Ok



![Debugger Config.](images/tmot.png) 

&nbsp;

**Step 2:** Power up the Debugee VM and you should ideally get a connection hit in your WinDbg like below. (If not, try rebooting the Debugee again when the booting phase is done)


![Successful Connection](images/connection.png) 

&nbsp;
 
**Step 3:** Let it boot completely and then click on Break to start a kd session, and then begin your kernel debugging
 


![Symbols Work](images/symcheck.png) 

&nbsp;

***Miscellaneous:*** Confirm your configured symbols settings are working and that you have symbols downloaded and synced for your debugging; you can use `x *!*` for this. In the image above, I have executed `dt nt!_KPCR` and from the output displaying the members of the PCR struct, I can confirm that mine is working as it should

&nbsp;
&nbsp;
## Concluding Thoughts…
Now that Apple has made the switch to Apple Silicon, I feel stumped because the M Series boasts even more powerful capabilities, yet I can’t transition to it, as my work and projects are characterized and currently based on the Intel/AMD Instruction Set Architecture.  
Also, with Apple's support for Intel Macs coming to a final end in a few years, I can’t help but see this solution as a short-lived victory….well, except if any of these two things happen:

1.	A technological leap that sees ARM CPUs virtualizing (not emulating) Intel-based OS

2.	Apple invoking a smart business move like maybe celebrating a 10 years anniversary of Independence by releasing a newer, more powerful, but ***limited*** units of Intel Macs, which are to be sold at a Premium price (like the ***Lamborghini Veneno*** or the ***Richard Mille RM 56-02 Sapphire*** watch), and to avoid potential sales conflict with their yearly new M-series unveiling, they can release these limited Intel-based units in late winter or early spring.  
Can't believe I just dropped a business idea!

Anyways that’s about it for now. I hope this post has been really helpful. Enjoy it while it lasts.  
Until next time, Cheers!


