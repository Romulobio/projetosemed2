// ========================
// FUNÇÕES DE GERENCIAMENTO DE SENHAS
// ========================

// Verificar se é admin master e carregar usuários
async function verificarPermissoesESenhas() {
    try {
        const response = await fetch('/api/verificar-permissao-admin');
        const result = await response.json();
        
        if (result.sucesso && result.tem_permissao) {
            document.getElementById('secaoAdminMaster').style.display = 'block';
            await carregarUsuariosParaSenha();
        }
    } catch (error) {
        console.error('Erro ao verificar permissões:', error);
    }
}

// Alterar própria senha
async function alterarMinhaSenha() {
    const senhaAtual = document.getElementById('senhaAtual').value;
    const novaSenha = document.getElementById('novaSenha').value;
    const confirmarSenha = document.getElementById('confirmarSenha').value;
    
    const mensagemDiv = document.getElementById('mensagemSenha');
    
    if (!senhaAtual || !novaSenha || !confirmarSenha) {
        mostrarMensagem('Preencha todos os campos!', 'erro');
        return;
    }
    
    if (novaSenha !== confirmarSenha) {
        mostrarMensagem('As senhas não coincidem!', 'erro');
        return;
    }
    
    if (novaSenha.length < 6) {
        mostrarMensagem('A senha deve ter pelo menos 6 caracteres!', 'erro');
        return;
    }
    
    try {
        const response = await fetch('/alterar-senha', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
                senha_atual: senhaAtual,
                nova_senha: novaSenha,
                confirmar_senha: confirmarSenha
            })
        });
        
        const result = await response.json();
        
        if (result.sucesso) {
            mostrarMensagem('✅ Senha alterada com sucesso!', 'sucesso');
            document.getElementById('senhaAtual').value = '';
            document.getElementById('novaSenha').value = '';
            document.getElementById('confirmarSenha').value = '';
        } else {
            mostrarMensagem('❌ ' + result.erro, 'erro');
        }
    } catch (error) {
        mostrarMensagem('❌ Erro ao alterar senha!', 'erro');
        console.error('Erro:', error);
    }
    
    function mostrarMensagem(texto, tipo) {
        mensagemDiv.textContent = texto;
        mensagemDiv.className = `mensagem-senha ${tipo}`;
        mensagemDiv.style.display = 'block';
    }
}

// Carregar usuários para o admin master
async function carregarUsuariosParaSenha() {
    try {
        const response = await fetch('/admin/usuarios');
        const result = await response.json();
        
        if (result.sucesso) {
            const select = document.getElementById('selectUsuarioSenha');
            select.innerHTML = '<option value="">Selecione um usuário</option>';
            
            result.usuarios.forEach(usuario => {
                const option = document.createElement('option');
                option.value = usuario.id;
                option.textContent = `${usuario.nome} (${usuario.email}) - ${usuario.tipo}`;
                select.appendChild(option);
            });
        }
    } catch (error) {
        console.error('Erro ao carregar usuários:', error);
    }
}

// Redefinir senha de outro usuário
async function redefinirSenhaUsuario() {
    const usuarioId = document.getElementById('selectUsuarioSenha').value;
    const novaSenha = document.getElementById('novaSenhaUsuario').value;
    
    if (!usuarioId) {
        alert('❌ Selecione um usuário!');
        return;
    }
    
    if (!novaSenha || novaSenha.length < 6) {
        alert('❌ A senha deve ter pelo menos 6 caracteres!');
        return;
    }
    
    if (!confirm(`Tem certeza que deseja redefinir a senha deste usuário?\n\nO usuário precisará usar esta nova senha no próximo login.`)) {
        return;
    }
    
    try {
        const response = await fetch('/admin/redefinir-senha', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
                usuario_id: usuarioId,
                nova_senha: novaSenha
            })
        });
        
        const result = await response.json();
        
        if (result.sucesso) {
            alert('✅ ' + result.mensagem);
            document.getElementById('novaSenhaUsuario').value = '';
            document.getElementById('selectUsuarioSenha').value = '';
        } else {
            alert('❌ ' + result.erro);
        }
    } catch (error) {
        alert('❌ Erro ao redefinir senha!');
        console.error('Erro:', error);
    }
}

// Observar quando a aba de Senhas for aberta
document.addEventListener('DOMContentLoaded', function() {
    const senhasView = document.getElementById('view-Senhas');
    
    if (senhasView) {
        const observer = new MutationObserver(function(mutations) {
            mutations.forEach(function(mutation) {
                if (mutation.type === 'attributes' && mutation.attributeName === 'style') {
                    if (senhasView.style.display !== 'none') {
                        verificarPermissoesESenhas();
                    }
                }
            });
        });
        
        observer.observe(senhasView, { attributes: true });
    }
});