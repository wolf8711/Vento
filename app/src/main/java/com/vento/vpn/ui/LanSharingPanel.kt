package com.vento.vpn.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.vento.vpn.platform.LanBinding
import com.vento.vpn.platform.LanSharing
import com.vento.vpn.platform.VentoVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable internal fun LanSharingPanel(){
    val state by LanSharing.state.collectAsState()
    var show by remember{mutableStateOf(false)}
    Text(if(state.running)"Раздача включена · ${state.binding?.address?.hostAddress}:${state.port}" else state.message,
        color=if(state.running)Color(0xFF75E2AF) else Color(0xFFA8B2C7),style=MaterialTheme.typography.bodySmall)
    Row(horizontalArrangement=Arrangement.spacedBy(6.dp)){
        TextButton(onClick={show=true}){Text("Раздача VPN по Wi-Fi")}
        if(state.running || state.starting)TextButton(onClick={LanSharing.stop()}){Text("Выключить")}
    }
    if(show)LanSharingDialog{show=false}
}

@Composable private fun LanSharingDialog(onDismiss:()->Unit){
    val app=LocalContext.current.applicationContext
    val state by LanSharing.state.collectAsState()
    val scope=rememberCoroutineScope()
    var candidates by remember{mutableStateOf<List<LanBinding>>(emptyList())}
    var selected by remember{mutableStateOf<LanBinding?>(null)}
    var verified by remember{mutableStateOf(false)}
    LaunchedEffect(app){
        while(true){
            val pair=withContext(Dispatchers.IO){
                LanSharing.bindings(app) to (VentoVpnService.verifiedLanRoute(app)!=null)
            }
            candidates=pair.first
            verified=pair.second
            if(selected !in candidates)selected=null
            delay(1800)
        }
    }
    AlertDialog(
        onDismissRequest=onDismiss,
        title={Text("Раздача VPN по Wi-Fi")},
        text={
            Column(Modifier.heightIn(max=480.dp).verticalScroll(rememberScrollState()),
                verticalArrangement=Arrangement.spacedBy(10.dp)){
                Text("Это прокси для второго телефона в той же доверенной сети Wi-Fi/точки доступа. Не прозрачная раздача всего VPN. Настройте точку доступа вручную.")
                Text("Только TCP: SOCKS5 CONNECT или HTTP CONNECT. UDP и обычный HTTP-прокси не поддерживаются. Клиенту нужен логин и пароль; они передаются в локальной сети без шифрования. Используйте только свою доверенную сеть.")
                if(state.running){
                    Text("Раздача включена",color=Color(0xFF75E2AF))
                    Text("Адрес: ${state.binding?.address?.hostAddress}")
                    Text("Порт: ${state.port}")
                    Text("Логин: ${state.credentials?.username}")
                    Text("Пароль: ${state.credentials?.password}")
                    Text("На втором телефоне подключитесь к этой же сети; в поддерживающем прокси приложении укажите адрес, порт и данные входа. Приложения без прокси не защищаются.")
                    Text("При смене VPN/сети или перезапуске раздача отключается. Пароль новый при каждом включении.")
                }else{
                    Text(state.message)
                    if(!verified)Text("Сначала подключите VPN и дождитесь подтверждённого HTTPS. Требуется полный маршрут через поддерживаемый прокси без исключений и прямых маршрутов.",
                        color=Color(0xFFFFB52E))
                    if(candidates.isEmpty())Text("Нет доступного частного адреса Wi-Fi/точки доступа.")
                    else{
                        Text("Выберите локальный адрес:")
                        candidates.forEach{binding->
                            Row(horizontalArrangement=Arrangement.spacedBy(6.dp)){
                                RadioButton(selected=selected==binding, onClick={selected=binding},enabled=!state.starting)
                                TextButton(onClick={selected=binding},enabled=!state.starting){
                                    Text("${binding.interfaceName} · ${binding.address.hostAddress}/${binding.prefixLength}")
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton={
            if(state.running || state.starting)TextButton(onClick={LanSharing.stop()}){
                Text("Выключить раздачу VPN")
            }else TextButton(enabled=verified && selected!=null,onClick={
                val binding=selected?:return@TextButton
                scope.launch{withContext(Dispatchers.IO){LanSharing.start(app,binding)}}
            }){Text("Включить раздачу VPN")}
        },
        dismissButton={TextButton(onClick=onDismiss){Text("Закрыть")}}
    )
}
